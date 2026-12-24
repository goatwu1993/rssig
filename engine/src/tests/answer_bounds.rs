//! What bounds the answer `rssig verify` prints (LIMIT-007): a certificate's
//! name with its warnings, the verified signatures of a rejected file, and
//! when a file's own warnings are given.
use super::*;
use crate::domain::{
    DatedRevocationReason, ErrorCode, NamedCertificate, Policy, Stage, VerificationError,
    WarnedPath, Warning,
};
use crate::result::Rejection;
use ::der::Decode;

/// A Name of exactly 1,024 octets of DER, the most an answer writes in full
/// (PATH-042): one attribute 2.5.4.`arc` whose value, of this tag, is `fill`
/// throughout.
fn name_at_the_cut(arc: u8, tag: u8, fill: u8) -> Name {
    let der = |length: usize| {
        let attribute = [tlv(6, &[0x55, 4, arc]), tlv(tag, &vec![fill; length])].concat();
        tlv(0x30, &tlv(0x31, &tlv(0x30, &attribute)))
    };
    let around = der(900).len() - 900;
    let der = der(1024 - around);
    assert_eq!(der.len(), 1024);
    Name::from_der(&der).unwrap()
}

/// The largest warning a path's certificate can have, as JSON.
fn largest_warning() -> String {
    let digest = "f".repeat(64);
    serde_json::to_string(&Warning::RevokedAfterSigning {
        path: WarnedPath::Timestamp,
        certificate_sha256: digest.clone(),
        crl_sha256: digest,
        revocation_time: u64::MAX,
        invalidity_time: Some(u64::MAX),
        reason: DatedRevocationReason::CessationOfOperation,
    })
    .unwrap()
}

/// A subject of 1,024 octets of DER is at most six times as many octets of
/// JSON whatever it holds: a control character, which the name's text
/// writes as a backslash and two digits and JSON with a second backslash,
/// a quotation mark, a backslash, a value of a type with no text (written
/// in hex) and an attribute with no short name. With the two warnings a
/// path's certificate can have, the name is within the 8 KiB that
/// `tests/spec.rs` allows each certificate an answer names
/// (`check_answer_size`).
#[test]
fn a_name_at_the_cut_and_its_warnings_fit_the_allowance_of_a_name() {
    const UTF8: u8 = 0x0c;
    const PRINTABLE: u8 = 0x13;
    const BMP: u8 = 0x1e;
    let mut longest = 0;
    for (arc, tag, fill) in [
        (3, UTF8, 0x01),
        (3, UTF8, 0x1f),
        (3, UTF8, 0x7f),
        (3, UTF8, b'"'),
        (3, UTF8, b'\\'),
        (3, UTF8, b','),
        (3, UTF8, b'#'),
        (3, UTF8, b' '),
        (3, PRINTABLE, 0x01),
        (3, BMP, 0x00),
        (3, BMP, 0x01),
        // An attribute x509-cert has no short name for.
        (0x7f, UTF8, 0x01),
        (0x7f, BMP, 0x01),
    ] {
        let name = name_at_the_cut(arc, tag, fill);
        let text = crate::report::name_display(&name);
        let written = serde_json::to_string(&text).unwrap();
        assert!(
            written.len() <= 6 * 1024,
            "2.5.4.{arc} of tag {tag:#x} filled with {fill:#x} is {} octets of JSON",
            written.len()
        );
        let named = NamedCertificate {
            sha256: "f".repeat(64),
            subject: Some(text.into()),
            subject_length: None,
        };
        let named = serde_json::to_string(&named).unwrap();
        // The name, a comma after it in its list, and its two warnings with
        // theirs.
        let whole = named.len() + 1 + 2 * (largest_warning().len() + 1);
        assert!(whole <= 8192, "{whole} octets for a name and its warnings");
        longest = longest.max(written.len());
    }
    // The test is of a name that costs several octets of JSON an octet: one
    // that cost one would hold whatever the cut.
    assert!(longest >= 4 * 1000, "{longest}");
}

/// A signature's page hashes are the one member of its answer that grows with
/// the file (LIMIT-007): 72 characters of hex for each page, by SHA-256.
/// Without them the answer of a PE of 1 MiB is within the bound of
/// `check_answer_size` (`tests/spec.rs`), and with them it is over it.
#[test]
fn an_answer_grows_with_the_file_by_its_page_hashes_alone() {
    let answers = [0, 1 << 20].map(|more| {
        let mut base = base_pe(true);
        base.resize(1024 + more, 0xab);
        let section = 152 + 240;
        base[section + 16..section + 20].copy_from_slice(&(512 + more as u32).to_le_bytes());
        let file = sign_pe(base, true, true, false);
        let verified = crate::verify::verify(&file, &opts(None, false)).unwrap();
        let mut answer = serde_json::to_value(verified.answer(Include::none())).unwrap();
        let digests = answer["signatures"][0]["digests"].as_object_mut().unwrap();
        let hashes = digests.remove("page_hashes").unwrap();
        // The headers, the pages of the section, and the end of the table.
        let pages = 1 + (512 + more).div_ceil(4096) + 1;
        assert_eq!(hashes["value"].as_str().unwrap().len(), 72 * pages);
        (serde_json::to_vec(&answer).unwrap().len(), 72 * pages)
    });
    let [(small, _), (large, table)] = answers;
    assert_eq!(large, small);
    let bound = 1024 + 1024 + 8192;
    assert!(large <= bound && large + table > bound, "{large}, {table}");
}

/// A rejected file's answer writes a verified signature as its place alone
/// (POLICY-004), so the signatures that verified before the failure add a
/// few octets each to a result that must fit the 64 KiB a failing result
/// may take (LIMIT-007), whatever certificates they carry.
#[test]
fn a_rejected_files_verified_signatures_are_their_places_alone() {
    let file = include_bytes!("../../../tests/fixtures/limit-reports-64.exe");
    let mut store = TrustStore::default();
    store
        .add_roots(include_bytes!("../../../tests/fixtures/root.der"))
        .unwrap();
    let options = opts(Some(&store), false);
    let verification = crate::verify::verify(file, &options).unwrap();
    let signatures = verification.signatures;
    assert_eq!(signatures.len(), 32);
    assert!(
        signatures
            .iter()
            .all(|signature| signature.result().is_ok())
    );
    let error = || VerificationError::new(ErrorCode::InvalidSignature, Stage::Cms, "the last one");
    let alone = Rejection::new(error(), Policy::of(&options, false));
    let alone = serde_json::to_vec(&alone.answer()).unwrap().len();
    let mut carrying = error();
    carrying.signatures = Some(signatures);
    let rejection = Rejection::new(carrying, Policy::of(&options, false));
    let answer = serde_json::to_value(rejection.answer()).unwrap();
    let listed = answer["signatures"].as_array().unwrap();
    assert_eq!(listed.len(), 32);
    for (at, entry) in listed.iter().enumerate() {
        let members: Vec<_> = entry.as_object().unwrap().keys().collect();
        let expected: &[&str] = if at == 0 {
            &["nested_depth", "verified"]
        } else {
            &["nested_depth", "parent", "verified"]
        };
        assert_eq!(members, expected, "signature {at}");
        assert_eq!(entry["verified"], true);
    }
    let written = serde_json::to_vec(&answer).unwrap().len();
    // `{"nested_depth":8,"parent":63,"verified":true},` is 47 octets.
    assert!(
        written <= alone + 32 * 47 + "\"signatures\":[],".len(),
        "{written} octets, {alone} without the signatures"
    );
}

/// A file's warning of unsigned settings is given exactly when its `rdp`
/// object lists one, and its warning of a catalog that is not verified
/// exactly when its `appx` object has such a catalog: no fixture is an RDP
/// file with every setting signed.
#[test]
fn a_files_own_warnings_follow_its_rdp_and_appx_objects() {
    let options = VerifyOptions::integrity_only(1_800_000_000);
    let unsigned = |verification: &crate::Verification| {
        verification.warnings().contains(&Warning::UnsignedSettings)
    };
    let rdp = include_bytes!("../../../tests/fixtures/good.rdp");
    let mut verification = crate::verify::verify(rdp, &options).unwrap();
    assert!(unsigned(&verification));
    verification.rdp.as_mut().unwrap().unsigned_settings.clear();
    assert!(!unsigned(&verification));
    verification.rdp = None;
    assert!(!unsigned(&verification));

    let unverified = |verification: &crate::Verification| {
        verification
            .warnings()
            .contains(&Warning::CatalogNotVerified)
    };
    let package = include_bytes!("../../../tests/fixtures/good-appx-catalog.msix");
    let mut verification = crate::verify::verify(package, &options).unwrap();
    assert!(unverified(&verification));
    verification.appx.as_mut().unwrap().code_integrity_catalog = None;
    assert!(!unverified(&verification));
    let plain = include_bytes!("../../../tests/fixtures/good.msix");
    assert!(!unverified(
        &crate::verify::verify(plain, &options).unwrap()
    ));
}

/// A `Verification` gives what its answer prints of the file itself: the
/// SHA-256 of its bytes, and an RDP file's and a package's own object, which
/// no other format has. Without a CRL source it says nothing of retrieval.
#[test]
fn a_verification_gives_the_files_digest_and_its_rdp_and_appx_objects() {
    let options = VerifyOptions::integrity_only(1_800_000_000);
    fn json<T: serde::Serialize>(value: &T) -> serde_json::Value {
        serde_json::to_value(value).unwrap()
    }
    for (file, rdp, appx) in [
        (
            &include_bytes!("../../../tests/fixtures/good.rdp")[..],
            true,
            false,
        ),
        (
            &include_bytes!("../../../tests/fixtures/good.msix")[..],
            false,
            true,
        ),
        (
            &include_bytes!("../../../tests/fixtures/good-pe64.exe")[..],
            false,
            false,
        ),
    ] {
        let verification = crate::verify::verify(file, &options).unwrap();
        let answer = verification.answer(crate::Include::none());
        let digest = crate::domain::hex(&crypto::Hash::Sha256.digest(file));
        assert_eq!(verification.file_sha256(), digest);
        assert_eq!(answer.file_sha256, digest);
        assert_eq!(verification.rdp().is_some(), rdp);
        assert_eq!(verification.appx().is_some(), appx);
        assert_eq!(json(&verification.rdp()), json(&answer.rdp));
        assert_eq!(json(&verification.appx()), json(&answer.appx));
        assert!(verification.crl_retrieval().is_none());
    }
}

/// A timestamp gives the digits its token states after the seconds, and none
/// where it states none. Printed for a debugger, a certificate of its token
/// is its length, not its octets: a token may carry megabytes of them.
#[test]
fn a_timestamp_gives_its_fraction_and_prints_a_token_certificate_as_its_length() {
    let options = VerifyOptions::integrity_only(1_800_000_000);
    let stamp = |file: &[u8]| {
        let verification = crate::verify::verify(file, &options).unwrap();
        let signature = verification.verified().next().unwrap();
        signature.timestamp().unwrap().clone()
    };
    let file = include_bytes!("../../../tests/fixtures/good-rfc3161-fractional.exe");
    let fractional = stamp(file);
    assert_eq!(fractional.fractional_seconds(), Some("5"));
    let whole = stamp(include_bytes!("../../../tests/fixtures/good-rfc3161.exe"));
    assert_eq!(whole.fractional_seconds(), None);
    let carried = whole.certificates();
    assert!(!carried.is_empty());
    let printed = alloc::format!("{whole:?}");
    for certificate in &carried {
        let octets = certificate.der().len();
        let as_length = alloc::format!("TokenCertificate {{ octets: {octets}, .. }}");
        assert!(printed.contains(&as_length), "{printed}");
    }
}

/// The SHA-256 of each certificate an answer lists when asked, in its order.
fn listed(verification: &crate::Verification) -> Vec<String> {
    let include = crate::Include::none().certificates(true);
    let answer = verification.answer(include);
    let listed = answer.certificates.iter();
    listed
        .map(|certificate| certificate.sha256.clone())
        .collect()
}

/// The certificates of a file verified under `root` without revocation.
fn verified_under(file: &[u8], root: &[u8]) -> crate::Verification {
    let mut store = TrustStore::default();
    store.add_roots(root).unwrap();
    crate::verify::verify(file, &opts(Some(&store), false)).unwrap()
}

/// Two orders of `--include certificates` that no fixture shows, on results
/// put together from those of real files: a timestamp whose path ends at a
/// root of its own lists that path, its root included, after the
/// timestamp's signer and before the certificates the token carries; and a
/// bundle's second member lists what only it has after the first's.
#[test]
fn certificates_are_listed_in_order_for_a_tsa_root_of_its_own_and_a_second_member() {
    let root = include_bytes!("../../../tests/fixtures/root.der");
    let other_root = include_bytes!("../../../tests/fixtures/root-explicit-false.der");
    let other = verified_under(
        include_bytes!("../../../tests/fixtures/good-intermediate-explicit-false.exe"),
        other_root,
    );
    let other_path = other.verified().next().unwrap().path.clone().unwrap();
    let of = |certificates: &[crate::x509::Certificate]| -> Vec<String> {
        let digests = certificates.iter();
        digests
            .map(|certificate| certificate.sha256().into())
            .collect()
    };

    // A token that carries a certificate beside its signer's, on no path.
    let mut stamped = verified_under(
        include_bytes!("../../../tests/fixtures/good-rfc3161-token-unused-certificate.msix"),
        root,
    );
    let before = listed(&stamped);
    let signature = stamped.signatures[0].verified_mut().unwrap();
    let own_path = of(&signature.path.as_ref().unwrap().certificates);
    let timestamp = signature.timestamp.as_mut().unwrap();
    let tsa = timestamp.signer.sha256().to_owned();
    let timestamp_carried: Vec<String> = timestamp
        .certificates()
        .iter()
        .map(|certificate| certificate.sha256().to_owned())
        .filter(|digest| *digest != tsa && !own_path.contains(digest))
        .collect();
    timestamp.path = Some(other_path.clone());
    let after = listed(&stamped);
    let moved = of(&other_path.certificates);
    assert!(moved.iter().all(|digest| !before.contains(digest)));
    // The signer's path ends before the TSA; the path given to the timestamp
    // follows the TSA at once, its root last.
    let at = |digest: &String| after.iter().position(|listed| listed == digest).unwrap();
    assert!(at(own_path.last().unwrap()) < at(&tsa));
    let follows: Vec<String> = after[at(&tsa) + 1..][..moved.len()].to_vec();
    assert_eq!(follows, moved);
    // What the token carries beside its signer comes after that path, and
    // nothing is listed twice.
    let carried = &timestamp_carried;
    assert!(!carried.is_empty());
    assert!(
        carried
            .iter()
            .all(|digest| at(digest) > at(moved.last().unwrap()))
    );
    let unique: std::collections::BTreeSet<_> = after.iter().collect();
    assert_eq!(unique.len(), after.len());
    let rest: Vec<&String> = after
        .iter()
        .filter(|digest| !moved.contains(digest))
        .collect();
    let kept: Vec<&String> = before
        .iter()
        .filter(|digest| after.contains(digest))
        .collect();
    assert_eq!(rest, kept);

    let mut bundle = verified_under(
        include_bytes!("../../../tests/fixtures/good-appxbundle-resource.msixbundle"),
        root,
    );
    assert!(!bundle.members.is_empty());
    let last = bundle.members.len();
    let one_member = listed(&bundle);
    bundle.members.push(other);
    let two_members = listed(&bundle);
    assert_eq!(two_members[..one_member.len()], one_member[..]);
    let second: Vec<String> = two_members[one_member.len()..].to_vec();
    assert_eq!(second, listed(&bundle.members[last]));
    assert!(!second.is_empty());
}

/// A rejected RDP file's policy says that the countersignature allowance is
/// off, as an accepted one's does (POLICY-006), whichever function judged
/// it; a rejected file of another format has what was asked.
#[test]
fn a_rejected_rdp_files_policy_has_no_allowance_whichever_function_judged_it() {
    use crate::format::Format;
    use crate::verify::{Verifier, verify, verify_as, verify_rdp, verify_with_hint};
    let mut options = VerifyOptions::integrity_only(1_800_000_000);
    options.allow_countersignature_content_type = true;
    let verifier = Verifier::new(&options);
    let allowance = |result: core::result::Result<crate::Verification, Rejection>| {
        result
            .unwrap_err()
            .policy()
            .allow_countersignature_content_type
    };
    let rdp = include_bytes!("../../../tests/fixtures/bad-rdp-cms-signature.rdp");
    let pe = include_bytes!("../../../tests/fixtures/bad-nested-signature.exe");
    for (entry, of_rdp, of_pe) in [
        ("verify", verify(rdp, &options), verify(pe, &options)),
        (
            "verify_with_hint",
            verify_with_hint(rdp, Some("a.rdp"), &options),
            verify_with_hint(pe, Some("a.exe"), &options),
        ),
        (
            "verify_as",
            verify_as(rdp, Format::Rdp, &options),
            verify_as(pe, Format::Pe, &options),
        ),
        (
            "verify_rdp and verify_pe",
            verify_rdp(rdp, &options),
            crate::verify::verify_pe(pe, &options),
        ),
        (
            "Verifier::verify_with_hint",
            verifier.verify_with_hint(rdp, None),
            verifier.verify_with_hint(pe, None),
        ),
        (
            "Verifier::verify_as",
            verifier.verify_as(rdp, Format::Rdp),
            verifier.verify_as(pe, Format::Pe),
        ),
    ] {
        assert!(!allowance(of_rdp), "{entry}, an RDP file");
        assert!(allowance(of_pe), "{entry}, a PE file");
    }
    #[cfg(feature = "retrieval")]
    {
        use crate::retrieval::{
            CrlRequest, CrlResponse, CrlSource, CrlSourceError, verify_with_crl_source,
        };
        struct Nothing;
        impl CrlSource for Nothing {
            fn crls(&mut self, _: &CrlRequest<'_>) -> Result<CrlResponse, CrlSourceError> {
                Ok(CrlResponse::default())
            }
        }
        assert!(!allowance(verify_with_crl_source(
            rdp,
            None,
            &options,
            &mut Nothing
        )));
        assert!(allowance(verify_with_crl_source(
            pe,
            None,
            &options,
            &mut Nothing
        )));
    }
}
