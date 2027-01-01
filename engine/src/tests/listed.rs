//! Files verified through the security catalog that lists them (CAT-005 to
//! CAT-010), where no case of `tests/cases.json` shows the rule.
use super::catalog_fixtures::{
    List, cabinet_without_reserve, digest_attribute, image, member, paged, signed, signed_by, whole,
};
use super::*;
use crate::{crypto::Hash, domain::*, format::Format, parse::catalog, verify::Verifier};

const LISTING: &[u8] = include_bytes!("../../../tests/fixtures/listing.cat");
const CAB: &[u8] = include_bytes!("../../../tests/fixtures/unsigned.cab");
const NO_RESERVE: &[u8] = include_bytes!("../../../tests/fixtures/unsigned-cab-no-reserve.cab");
const PE: &[u8] = include_bytes!("../../../tests/fixtures/unsigned.exe");

fn options() -> VerifyOptions<'static> {
    VerifyOptions::integrity_only(NOW)
}

fn any() -> VerifyOptions<'static> {
    VerifyOptions {
        signatures: SignaturePolicy::Any,
        ..options()
    }
}

fn through(catalog: &[u8], file: &[u8]) -> Result<Verification, Rejection> {
    let options = options();
    Verifier::new(&options).with_catalog(catalog).verify(file)
}

fn through_any(catalog: &[u8], file: &[u8]) -> Result<Verification, Rejection> {
    let any = any();
    Verifier::new(&any).with_catalog(catalog).verify(file)
}

fn code(result: Result<Verification, Rejection>) -> ErrorCode {
    result.unwrap_err().error().code
}

/// The catalog of `members`, signed by the test publisher.
fn listing(members: Vec<Vec<u8>>) -> Vec<u8> {
    signed(List::new(2, members).encode())
}

fn other_list() -> Vec<u8> {
    List::new(2, vec![whole(b"another")]).encode()
}

/// CAT-006, CAT-007: every byte of a listed PE or cabinet without a signature
/// counts, those its digest leaves out too: a flipped bit is accepted in the PE
/// checksum alone.
#[test]
fn no_byte_of_a_listed_file_can_change() {
    // The optional header's CheckSum, which Authenticode leaves out.
    let checksum = 216..220;
    for file in [CAB, NO_RESERVE, PE] {
        through(LISTING, file).unwrap();
        for at in 0..file.len() {
            let mut changed = file.to_vec();
            changed[at] ^= 1;
            let accepted = through(LISTING, &changed).is_ok();
            let left_out = file == PE && checksum.contains(&at);
            assert_eq!(accepted, left_out, "byte {at} of {}", file.len());
        }
    }
}

/// CAT-006: the digest of an image covers the zeros up to a multiple of 8
/// bytes, so that the same image with them added is the one listed.
#[test]
fn an_image_is_listed_with_and_without_the_zeros_that_align_it() {
    let odd = [PE, b"odd"].concat();
    let catalog = listing(vec![image(&odd)]);
    for zeros in 0..=6 {
        let file = [&odd[..], &vec![0; zeros]].concat();
        assert_eq!(through(&catalog, &file).is_ok(), zeros <= 5, "{zeros}");
    }
}

/// CAT-007: what no digest covers of a file without a signature is zero.
#[test]
fn a_field_of_no_signature_is_zero_in_a_listed_file() {
    const DIRECTORY: usize = 152 + 144;
    for at in [DIRECTORY, DIRECTORY + 4] {
        let mut half = PE.to_vec();
        half[at] = 8;
        let failure = through(LISTING, &half).unwrap_err();
        assert_eq!(failure.error().code, ErrorCode::InvalidPe, "{at}");
        assert!(failure.error().causes.join(" ").contains("not zero"));
    }
    let mut cab = NO_RESERVE.to_vec();
    cab[4] = 1;
    // Its digest is the listed one: it is the field that refuses it.
    assert_eq!(
        cabinet_without_reserve(&cab),
        cabinet_without_reserve(NO_RESERVE)
    );
    assert_eq!(code(through(LISTING, &cab)), ErrorCode::InvalidCab);
}

/// CAT-005: what is no catalog lists nothing, though under `any` a nested
/// signature in it is a good catalog's.
#[test]
fn what_is_no_catalog_lists_nothing_under_any() {
    let list = List::new(2, vec![image(PE)]).encode();
    let nested = signed_by(signature_policy::other_signer(), list, vec![]);
    let good = signed_by(identity(), other_list(), vec![nested]);
    through_any(&good, PE).unwrap();
    // Each octet whose change leaves the DER around it whole: the content
    // type of the primary signature, and the usage of its list.
    for name in [catalog::CTL, catalog::CATALOG_LIST] {
        let name = oid(name);
        let at = good.windows(name.len()).position(|w| w == name).unwrap();
        let mut other = good.clone();
        other[at + name.len() - 1] ^= 1;
        let refusal = through_any(&other, PE).unwrap_err();
        assert_eq!(refusal.error().code, ErrorCode::MalformedCms);
        assert_eq!(refusal.error().stage, Stage::Cms);
    }
}

/// CAT-009: a digest decides, and nothing else a member has: not the tag that
/// makecat makes of it.
#[test]
fn the_tag_of_a_member_decides_nothing() {
    let digest = Hash::Sha256.digest(CAB);
    let navx = include_bytes!("../../../tests/fixtures/unsigned.navx");
    let listed = Hash::Sha256.digest(navx);
    let other_tag = member(&digest, &[digest_attribute(Hash::Sha256, &listed)]);
    let tag_alone = member(&listed, &[]);
    assert!(through(&listing(vec![other_tag]), navx).is_ok());
    assert_eq!(
        code(through(&listing(vec![tag_alone]), navx)),
        ErrorCode::FileNotInCatalog
    );
}

/// CAT-003: a list that is malformed after the member that has the file lists
/// nothing.
#[test]
fn a_list_malformed_after_the_member_lists_nothing() {
    let broken = seq(&[vec![5, 0]]);
    let refusal = through(&listing(vec![image(PE), broken]), PE).unwrap_err();
    assert_eq!(refusal.error().code, ErrorCode::MalformedCms);
    assert_eq!(refusal.error().stage, Stage::Cms);
}

/// CAT-009: a member of SHA-384 or SHA-512 lists a file as one of SHA-256
/// does, and a SHA-1 member before it takes nothing away.
#[test]
fn a_member_of_each_algorithm_lists_a_file() {
    let navx = include_bytes!("../../../tests/fixtures/unsigned.navx");
    let of = |hash: Hash| member(b"tag", &[digest_attribute(hash, &hash.digest(navx))]);
    for hash in [Hash::Sha256, Hash::Sha384, Hash::Sha512] {
        let verified = through(&listing(vec![of(Hash::Sha1), of(hash)]), navx).unwrap();
        let signature = verified.signatures()[0].result().unwrap();
        let digest = signature.digests().file.as_ref().unwrap();
        assert_eq!(digest.algorithm, hash.algorithm());
        assert_eq!(digest.value, hex(&hash.digest(navx)));
    }
}

/// CAT-010: page hashes that match are reported; of SHA-1 they need the
/// option. A member whose page hashes differ or cannot be read does not list the
/// image, and takes nothing from another that does.
#[test]
fn the_page_hashes_of_a_member_are_checked() {
    let good = include_bytes!("../../../tests/fixtures/good-pe64.exe");
    let pages = |hash| crate::pe::Pe::parse(good).unwrap().page_hashes(hash);
    let sha256 = pages(Hash::Sha256).unwrap();
    let digests = |members, options: &VerifyOptions<'_>| {
        let catalog = listing(members);
        let verified = Verifier::new(options).with_catalog(&catalog).verify(PE);
        verified.map(|v| v.signatures()[0].result().unwrap().digests().clone())
    };
    let found = digests(vec![paged(PE, sha256.clone())], &options()).unwrap();
    assert_eq!(found.page_hashes.unwrap().value, hex(&sha256));
    let mut changed = sha256.clone();
    changed[4] ^= 1;
    let found = digests(
        vec![paged(PE, changed), paged(PE, sha256.clone())],
        &options(),
    );
    assert!(found.unwrap().page_hashes.is_some());

    // Of an image whose headers are over a page no page hashes are made (PE-002).
    let mut wide = PE.to_vec();
    wide.splice(512..512, [0; 4096]);
    for at in [152 + 60, 152 + 240 + 20] {
        wide[at..at + 4].copy_from_slice(&4608u32.to_le_bytes());
    }
    through(&listing(vec![image(&wide)]), &wide).unwrap();
    let failure = through(&listing(vec![paged(&wide, sha256.clone())]), &wide).unwrap_err();
    assert_eq!(failure.error().code, ErrorCode::InvalidPe);
    assert_eq!(failure.error().stage, Stage::PageHashes);

    let sha1 = pages(Hash::Sha1).unwrap();
    // A member with the last arc of the page hashes' OID as given: 1 is SHA-1,
    // 2 SHA-256, and any other names none that can be read.
    let named = |hashes: &[u8], arc| {
        let mut member = paged(PE, hashes.to_vec());
        let sha256 = oid(&[43, 6, 1, 4, 1, 130, 55, 2, 3, 2]);
        let at = member.windows(sha256.len()).position(|w| w == sha256);
        member[at.unwrap() + sha256.len() - 1] = arc;
        member
    };
    let unread = || named(&sha256, 9);
    let failure = digests(vec![unread()], &options()).unwrap_err();
    assert_eq!(failure.error().code, ErrorCode::MalformedCms);
    assert_eq!(failure.error().stage, Stage::PageHashes);
    digests(vec![unread(), image(PE)], &options()).unwrap();
    let legacy = named(&sha1, 1);
    let failure = digests(vec![legacy.clone()], &options()).unwrap_err();
    assert_eq!(failure.error().code, ErrorCode::WeakAlgorithm);
    assert_eq!(failure.error().stage, Stage::PageHashes);
    let allowed = VerifyOptions {
        allow_sha1: true,
        ..options()
    };
    let found = digests(vec![legacy], &allowed).unwrap();
    assert_eq!(found.page_hashes.unwrap().value, hex(&sha1));
}

/// CAT-008: under `any` the list of a nested signature that verifies decides,
/// also where the primary one fails; the digests stand on it alone.
#[test]
fn a_nested_signature_lists_a_file_where_the_primary_fails() {
    let list = List::new(2, vec![whole(b"x"), image(PE)]).encode();
    let nested = signed_by(signature_policy::other_signer(), list, vec![]);
    let mut catalog = signed_by(identity(), other_list(), vec![nested]);
    // The primary's list, which its message digest no longer covers.
    let tag = Hash::Sha256.digest(b"another");
    let at = catalog.windows(tag.len()).position(|w| w == tag).unwrap();
    catalog[at] ^= 1;
    assert_eq!(
        code(through(&catalog, PE)),
        ErrorCode::ContentDigestMismatch
    );
    let any = any();
    let verified = Verifier::new(&any).with_catalog(&catalog).verify(PE);
    let verified = verified.unwrap();
    let [primary, nested] = verified.signatures() else {
        panic!("two signatures");
    };
    assert!(primary.result().is_err());
    assert!(nested.result().unwrap().digests().image.is_some());
}

/// CAT-005, CAT-008: a file that is not listed is refused with what the
/// catalog's signatures gave, and the answer names the catalog.
#[test]
fn a_refusal_names_the_catalog_and_its_signatures() {
    let good = include_bytes!("../../../tests/fixtures/good-pe32.exe");
    let rejected = through(LISTING, good).unwrap_err();
    assert_eq!(rejected.error().code, ErrorCode::FileNotInCatalog);
    assert_eq!(rejected.error().stage, Stage::Catalog);
    assert!(rejected.signatures()[0].is_verified());
    let sha256 = hex(&Hash::Sha256.digest(LISTING));
    assert_eq!(rejected.catalog().unwrap().sha256, sha256);
    assert_eq!(rejected.answer().catalog.unwrap().sha256, sha256);
    // Also where no signature was reached, and not without a catalog.
    let rejected = through(LISTING, b"MZ").unwrap_err();
    assert_eq!(rejected.catalog().unwrap().sha256, sha256);
    let rejected = verify::verify(b"MZ", &options()).unwrap_err();
    assert!(rejected.catalog().is_none());
}

/// CAT-005: the result is the listed file's but for the signatures: it warns
/// of no unchecked file, and the allowance for a countersignature's content
/// type is the caller's, which the signature of an RDP file never gets
/// (POLICY-006).
#[test]
fn a_listed_file_has_neither_the_warning_nor_the_policy_of_its_format() {
    let allowing = VerifyOptions {
        allow_countersignature_content_type: true,
        ..options()
    };
    let verifier = || Verifier::new(&allowing).with_catalog(LISTING);
    let cat = include_bytes!("../../../tests/fixtures/good.cat");
    let verified = verifier().verify(cat).unwrap();
    assert_eq!(verified.format(), VerifiedFormat::CatalogAuthenticode);
    assert!(!verified.warnings().contains(&Warning::NoFileChecked));
    let rdp = include_bytes!("../../../tests/fixtures/unsigned.rdp");
    let verified = verifier().verify_with_hint(rdp, Some("a.rdp")).unwrap();
    assert!(verified.rdp().is_none());
    assert!(verified.policy().allow_countersignature_content_type);
    let signed = include_bytes!("../../../tests/fixtures/good.rdp");
    let rejected = verifier()
        .verify_with_hint(signed, Some("a.rdp"))
        .unwrap_err();
    assert!(rejected.policy().allow_countersignature_content_type);
}

/// CAT-007: a caller that names the format names the file's.
#[test]
fn the_format_a_caller_gives_is_the_files() {
    let options = options();
    let verifier = || Verifier::new(&options).with_catalog(LISTING);
    verifier().verify_as(CAB, Format::Cab).unwrap();
    for (format, expected) in [
        (Format::Catalog, ErrorCode::UnsupportedFormat),
        (Format::Pe, ErrorCode::InvalidPe),
    ] {
        assert_eq!(code(verifier().verify_as(CAB, format)), expected);
    }
}

/// CAT-005: the verification made last (`verify::judged_last`) is through the
/// catalog too, and reports to the same logger.
#[test]
fn the_last_verification_keeps_the_catalog() {
    let options = options();
    struct Silent;
    impl crate::log::Logger for Silent {
        fn log(&self, _: &crate::log::Record<'_>) {}
    }
    let budget = Verifier::new(&options)
        .with_catalog(LISTING)
        .with_logger(&Silent)
        .budget()
        .for_the_last();
    assert!(budget.log.0.is_some());
    let last = |file: &[u8], format| {
        crate::verify::verify_inner_budget(file, &options, format, &budget).map(|_| ())
    };
    last(CAB, Format::Cab).unwrap();
    let good = include_bytes!("../../../tests/fixtures/good-pe32.exe");
    let error = last(good, Format::Pe).unwrap_err();
    let error = error.downcast_ref::<VerificationError>().unwrap();
    assert_eq!(error.code, ErrorCode::FileNotInCatalog);
}

/// CAT-008 with a CRL source: each pass is through the catalog, and the source
/// is asked about a signature set aside for want of a CRL, as its list may be
/// the one that holds the file.
#[cfg(feature = "retrieval")]
#[test]
fn a_source_is_asked_about_the_signature_that_may_list_the_file() {
    use crate::retrieval::{CrlRequest, CrlResponse, CrlSource, CrlSourceError, SourcedCrl};
    const LATER: u64 = NOW + 10000;
    struct Answers(Vec<u8>, usize);
    impl CrlSource for Answers {
        fn crls(&mut self, _: &CrlRequest<'_>) -> Result<CrlResponse, CrlSourceError> {
            self.1 += 1;
            let mut response = CrlResponse::default();
            response.crls.push(SourcedCrl::new(self.0.clone()));
            Ok(response)
        }
    }
    let party = failure_certificates::party(1, Some(failure_certificates::CODE_SIGNING), LATER, 0);
    let list = List::new(2, vec![image(PE)]).encode();
    let body = der::one(&list, 0x30).unwrap().body;
    let signer = signer_info(
        &party.id,
        body,
        Some(crate::parse::catalog::CTL),
        vec![],
        vec![],
    );
    let content = seq(&[oid(crate::parse::catalog::CTL), tlv(0xa0, &list)]);
    let nested = signed_data_parts(&[sha256_alg()], content, party.held.concat(), signer);
    let catalog = signed_by(identity(), other_list(), vec![nested.clone()]);
    let refusing = List::new(2, vec![paged(PE, vec![9; 36])]).encode();
    let refusing = signed_by(identity(), refusing, vec![nested]);
    // The CRL of the root covers the primary signer and the nested one's CA.
    let mut store = trust();
    store.add_crl(&crl(false, false)).unwrap();
    let answer = |revoked| {
        crl_applicability::crl_full(
            "CN=CA 1",
            &failure_certificates::key(10_001),
            NOW - 100,
            Some(LATER),
            None,
            vec![],
            revoked,
        )
    };
    let missing = answer(None);
    let listing = answer(Some(vec![crate::x509_model::RevokedCert {
        serial_number: crate::x509_model::tests::listed(
            party.id.cert.tbs_certificate.serial_number.clone(),
        ),
        revocation_date: tm(NOW - 200),
        crl_entry_extensions: None,
    }]));
    let options = VerifyOptions {
        signatures: SignaturePolicy::Any,
        ..VerifyOptions::trusted(&store, NOW)
    };
    let run_through = |catalog: &[u8], file: &[u8], answer: &[u8]| {
        let mut source = Answers(answer.to_vec(), 0);
        let verifier = Verifier::new(&options).with_catalog(catalog);
        let result = verifier.verify_with_crl_source(file, None, &mut source);
        (result, source.1)
    };
    let run = |file: &[u8], answer: &[u8]| run_through(&catalog, file, answer);
    let (result, asked) = run(PE, &missing);
    assert!(result.unwrap().catalog().is_some());
    assert_eq!(asked, 1);
    // So too where a list that verifies has the file and refuses it (CAT-010).
    let (result, asked) = run_through(&refusing, PE, &missing);
    assert!(result.is_ok());
    assert_eq!(asked, 1);
    // Its CRL revokes its certificate, or is not found: no other list holds
    // the file.
    for answer in [&listing[..], b""] {
        let (result, asked) = run(PE, answer);
        assert_eq!((code(result), asked), (ErrorCode::FileNotInCatalog, 1));
    }
    // The primary's revocation is the catalog's failure and no refusal of the
    // file, so no other signature is asked about (CRL-029).
    let mut revoking = trust();
    revoking.add_crl(&crl(true, false)).unwrap();
    let revoked = VerifyOptions {
        trust: Some(&revoking),
        ..options
    };
    let mut source = Answers(missing.clone(), 0);
    let verifier = Verifier::new(&revoked).with_catalog(&catalog);
    let result = verifier.verify_with_crl_source(PE, None, &mut source);
    assert_eq!((code(result), source.1), (ErrorCode::CertificateRevoked, 0));
    // A source that stops before it gave the CRL is named, for each refusal.
    struct Stops;
    impl CrlSource for Stops {
        fn crls(&mut self, _: &CrlRequest<'_>) -> Result<CrlResponse, CrlSourceError> {
            Err(CrlSourceError::new(
                crate::retrieval::CrlSourceErrorKind::Abort,
                "spent",
            ))
        }
    }
    for (catalog, expected) in [
        (&catalog, ErrorCode::FileNotInCatalog),
        (&refusing, ErrorCode::PageHashMismatch),
    ] {
        let verifier = Verifier::new(&options).with_catalog(catalog);
        let refused = verifier.verify_with_crl_source(PE, None, &mut Stops);
        let refused = refused.unwrap_err();
        assert_eq!(refused.error().code, expected);
        assert_eq!(refused.error().details()["retrieval_aborted"], true);
    }
    // No signature that verifies without revocation lists this one.
    let (result, asked) = run(CAB, &missing);
    assert_eq!((code(result), asked), (ErrorCode::FileNotInCatalog, 0));
}

/// CAT-007: what a file's own verification refuses for a fault that is no
/// signature's, it refuses for a listed file too, with the same code, signed
/// or not; any other package is listed.
#[cfg(all(feature = "msi", feature = "appx"))]
#[test]
fn a_malformed_package_is_refused_though_it_is_listed() {
    let allow_sha1 = VerifyOptions {
        allow_sha1: true,
        ..options()
    };
    let mut names: Vec<_> = std::fs::read_dir(generated_fixtures::fixtures_dir())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .filter(|name| {
            [
                ".msi",
                ".msp",
                ".msix",
                ".appx",
                ".msixbundle",
                ".appxbundle",
            ]
            .iter()
            .any(|end| name.ends_with(end))
        })
        .collect();
    names.sort();
    let of_the_structure = |code| {
        matches!(
            code,
            ErrorCode::InvalidMsi
                | ErrorCode::InvalidAppx
                | ErrorCode::UnsupportedAppx
                | ErrorCode::BlockHashMismatch
        )
    };
    let (mut malformed, mut badly_signed) = (0, 0);
    for name in names {
        let bytes = std::fs::read(generated_fixtures::fixtures_dir().join(&name)).unwrap();
        let alone = verify::verify(&bytes, &allow_sha1).err();
        let alone = alone.map(|rejected| rejected.error().code);
        let listed = through(&listing(vec![whole(&bytes)]), &bytes).err();
        let listed = listed.map(|rejected| rejected.error().code);
        if alone.is_some_and(of_the_structure) {
            assert_eq!(listed, alone, "{name}");
            malformed += 1;
        } else if listed.is_some() && listed != alone {
            // The digest of its own signature hid the fault.
            assert_eq!(alone, Some(ErrorCode::AppxDigestMismatch), "{name}");
            assert!(listed.is_some_and(of_the_structure), "{name}");
        } else if listed.is_some() {
            // The block map's hash algorithm, which is no signature's.
            assert_eq!(alone, Some(ErrorCode::UnsupportedAlgorithm), "{name}");
        } else if alone.is_some() {
            badly_signed += 1;
        }
    }
    assert!(malformed > 50, "{malformed}");
    assert!(badly_signed > 50, "{badly_signed}");

    // Without a signature too, where the file's own verification ends at that.
    let mut unsigned = std::fs::read(generated_fixtures::fixtures_dir().join("unsigned.msix"));
    let unsigned = unsigned.as_mut().unwrap();
    let map = unsigned.windows(10).position(|at| at == b"<BlockMap ");
    unsigned[map.unwrap() + 1] ^= 1;
    let refused = through(&listing(vec![whole(unsigned)]), unsigned);
    assert_eq!(code(refused), ErrorCode::InvalidAppx);

    // A member is not expanded past what the bundle and its packages may
    // declare together: nothing has checked a signature yet.
    let over =
        include_bytes!("../../../tests/fixtures/bad-appxbundle-declared-over-256-mib.msixbundle");
    let refused = through(&listing(vec![whole(over)]), over).unwrap_err();
    assert_eq!(
        refused.error().message,
        "bundle packages' total uncompressed size limit"
    );
}

/// CAT-007: a WSF with no signature is held to the XML rules of one that has
/// one, which its own verification does not reach.
#[cfg(feature = "xml")]
#[test]
fn a_listed_wsf_is_well_formed() {
    let through = |wsf: &[u8]| {
        let options = options();
        let catalog = listing(vec![whole(wsf)]);
        let verifier = Verifier::new(&options).with_catalog(&catalog);
        verifier.verify_with_hint(wsf, Some("a.wsf"))
    };
    let good = include_bytes!("../../../tests/fixtures/unsigned-wsh.wsf");
    assert!(through(good).is_ok());
    let signed = include_bytes!("../../../tests/fixtures/good-wsh.wsf");
    assert!(through(signed).is_ok());
    for malformed in [
        "not xml at all",
        "<job><script>x</job></nope>",
        "<!DOCTYPE x [<!ENTITY a SYSTEM 'b'>]><job></job>",
        "<job><signature></signature></job>",
        "<jobs></jobs>",
    ] {
        let refused = through(malformed.as_bytes());
        assert_eq!(code(refused), ErrorCode::InvalidWsh, "{malformed}");
    }
}

/// CAT-007: a listed file of each format with one signature block holds it well
/// formed, though the catalog has the digest of the very bytes.
#[test]
fn a_listed_script_has_a_well_formed_signature_block() {
    let options = options();
    let through = |name: &str, file: &[u8]| {
        let catalog = listing(vec![whole(file)]);
        let verifier = Verifier::new(&options).with_catalog(&catalog);
        verifier.verify_with_hint(file, Some(name))
    };
    for (name, good, expected) in [
        (
            "a.js",
            &include_bytes!("../../../tests/fixtures/good-wsh.js")[..],
            ErrorCode::InvalidWsh,
        ),
        (
            "a.ps1",
            include_bytes!("../../../tests/fixtures/good-powershell.ps1"),
            ErrorCode::InvalidPowershell,
        ),
        (
            "a.ps1xml",
            include_bytes!("../../../tests/fixtures/good-psxml.ps1xml"),
            ErrorCode::InvalidPowershell,
        ),
        (
            "a.navx",
            include_bytes!("../../../tests/fixtures/good.navx"),
            ErrorCode::InvalidNavx,
        ),
        (
            "a.rdp",
            include_bytes!("../../../tests/fixtures/good.rdp"),
            ErrorCode::InvalidRdp,
        ),
    ] {
        assert!(through(name, good).is_ok(), "{name}");
        let cut = &good[..good.len() - 3];
        assert_eq!(code(through(name, cut)), expected, "{name}");
    }
}

/// CAT-007: a listed catalog holds a trust list CAT-003 admits, signed or not.
/// Its fault is not at `cms`, where the catalog's own are.
#[test]
fn a_listed_catalog_has_a_well_formed_list() {
    let refused = |catalog: &[u8]| through(&listing(vec![whole(catalog)]), catalog).err();
    let broken = include_bytes!("../../../tests/fixtures/bad-cat-no-members.cat");
    let refusal = refused(broken).unwrap();
    assert_eq!(refusal.error().code, ErrorCode::MalformedCms);
    assert_eq!(refusal.error().stage, Stage::Input);
    for catalog in [
        &include_bytes!("../../../tests/fixtures/unsigned.cat")[..],
        include_bytes!("../../../tests/fixtures/bad-listing-signature.cat"),
    ] {
        assert!(refused(catalog).is_none());
    }
}

/// CAT-010: a list that repeats a refused member costs one digest of the file,
/// one of its pages and one of what the error kept quotes, not one for each.
#[test]
fn a_repeated_member_is_quoted_once() {
    let members = vec![paged(PE, vec![9; 36]); 50];
    verify::listed::DIGESTED.take();
    let refusal = through(&listing(members), PE).unwrap_err();
    assert_eq!(refusal.error().code, ErrorCode::PageHashMismatch);
    assert!(refusal.error().details().contains_key("page_hashes"));
    assert_eq!(verify::listed::DIGESTED.take(), 3);
}
