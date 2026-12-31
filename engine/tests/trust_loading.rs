#![cfg(feature = "verify-core")]
#[path = "common/crosscheck.rs"]
mod crosscheck;
#[path = "common/whole.rs"]
mod whole;
use rssig_engine::{
    Include, TrustLoadErrorCode as Code, TrustLoadErrorKind as Kind, TrustStore, VerifyOptions,
};
use whole::Whole;

const IMAGE: &[u8] = include_bytes!("../../tests/fixtures/good-pe64.exe");
const ROOT: &[u8] = include_bytes!("../../tests/fixtures/root.der");
const CRL: &[u8] = include_bytes!("../../tests/fixtures/good.crl");

/// The whole result of `IMAGE` under `store`, or why it was rejected.
fn verify(
    store: &TrustStore,
) -> Result<(serde_json::Value, String), rssig_engine::domain::VerificationError> {
    rssig_engine::verify_pe(IMAGE, &VerifyOptions::trusted(store, 1800000000))
        .map(|verification| verification.whole())
        .map_err(rssig_engine::Rejection::into_error)
}

#[test]
fn failed_root_bundle_cannot_partially_establish_trust() {
    for (bytes, code, index) in [
        (
            include_bytes!("../../tests/fixtures/root-bundle-unsupported.pem").as_slice(),
            Code::UnsupportedAnchor,
            2,
        ),
        (
            include_bytes!("../../tests/fixtures/root-bundle-invalid.pem").as_slice(),
            Code::InvalidEncoding,
            2,
        ),
        (
            include_bytes!("../../tests/fixtures/root-bundle-invalid-first.pem").as_slice(),
            Code::InvalidEncoding,
            1,
        ),
        (
            include_bytes!("../../tests/fixtures/root-bundle-trailing.pem").as_slice(),
            Code::InvalidEncoding,
            2,
        ),
        (
            include_bytes!("../../tests/fixtures/root-bundle-truncated.pem").as_slice(),
            Code::InvalidEncoding,
            2,
        ),
    ] {
        let mut store = TrustStore::default();
        store.add_crl(CRL).unwrap();
        let error = store.add_roots(bytes).unwrap_err();
        assert_eq!(error.kind(), Kind::Roots);
        assert_eq!(error.code(), code);
        assert_eq!(error.entry_index(), Some(index));
        assert!(std::error::Error::source(&error).is_some());
        assert_eq!(
            verify(&store).unwrap_err().code,
            rssig_engine::domain::ErrorCode::UntrustedRoot
        );
        store.add_roots(ROOT).unwrap();
        let before = verify(&store).unwrap();
        assert!(store.add_roots(bytes).is_err());
        assert_eq!(verify(&store).unwrap(), before);
    }
}

#[test]
fn failed_crl_bundle_cannot_partially_supply_revocation() {
    for (bytes, index) in [
        (
            include_bytes!("../../tests/fixtures/crl-bundle-invalid.pem").as_slice(),
            2,
        ),
        (
            include_bytes!("../../tests/fixtures/crl-bundle-invalid-first.pem").as_slice(),
            1,
        ),
        (
            include_bytes!("../../tests/fixtures/crl-bundle-trailing.pem").as_slice(),
            2,
        ),
    ] {
        let mut store = TrustStore::default();
        store.add_roots(ROOT).unwrap();
        let error = store.add_crl(bytes).unwrap_err();
        assert_eq!(error.kind(), Kind::Crl);
        assert_eq!(error.code(), Code::InvalidEncoding);
        assert_eq!(error.entry_index(), Some(index));
        assert_eq!(
            verify(&store).unwrap_err().code,
            rssig_engine::domain::ErrorCode::RevocationUnknown
        );
        store.add_crl(CRL).unwrap();
        let before = verify(&store).unwrap();
        assert!(store.add_crl(bytes).is_err());
        assert_eq!(verify(&store).unwrap(), before);
    }
}

#[test]
fn repeated_der_and_pem_loads_preserve_reports_and_original_bytes() {
    let mut store = TrustStore::default();
    store.add_roots(ROOT).unwrap();
    store.add_crl(CRL).unwrap();
    let before = verify(&store).unwrap();
    // TRUST-007 (TRUST-T004): a repeat spends none of what an application
    // bounds the store by, its root and CRL counts and its DER bytes.
    let held = (store.root_count(), store.crl_count(), store.encoded_len());
    assert_eq!(held, (1, 1, ROOT.len() + CRL.len()));
    for _ in 0..2 {
        store.add_roots(ROOT).unwrap();
        store.add_crl(CRL).unwrap();
        store
            .add_roots(include_bytes!(
                "../../tests/fixtures/root-bundle-duplicate.pem"
            ))
            .unwrap();
        store
            .add_crl(include_bytes!(
                "../../tests/fixtures/crl-bundle-duplicate.pem"
            ))
            .unwrap();
    }
    assert_eq!(
        (store.root_count(), store.crl_count(), store.encoded_len()),
        held
    );
    assert_eq!(verify(&store).unwrap(), before);
    let hex = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
    let options = VerifyOptions::trusted(&store, 1800000000);
    let verification = rssig_engine::verify_pe(IMAGE, &options).unwrap();
    assert_eq!(verification.whole(), before);
    let path = verification.signatures()[0].result().unwrap().path();
    assert_eq!(path.unwrap().certificates()[1].der(), ROOT);
    // A CRL is named by the digest of the bytes it was loaded from (CRL-065),
    // and the result holds those bytes: the CRLs it lists are the store's.
    use sha2::Digest;
    let sha256 = hex(&sha2::Sha256::digest(CRL));
    assert_eq!(verification.crls().len(), 1);
    assert_eq!(verification.crls()[0].sha256(), sha256);
    assert_eq!(verification.crls()[0].der(), CRL);
    let (answer, _) = before;
    assert_eq!(answer["crls"].as_array().unwrap().len(), 1);
    assert_eq!(answer["crls"][0]["sha256"], sha256);
}

#[test]
fn empty_or_whitespace_input_is_explicitly_rejected() {
    let mut store = TrustStore::default();
    for bytes in [b"".as_slice(), b" \r\n\t"] {
        for error in [
            store.add_roots(bytes).unwrap_err(),
            store.add_crl(bytes).unwrap_err(),
        ] {
            assert_eq!(error.code(), Code::EmptyInput);
            assert_eq!(error.entry_index(), None);
        }
    }
}

#[test]
fn loaded_forged_crl_is_not_authenticated_even_with_revocation_disabled() {
    let mut store = TrustStore::default();
    store.add_roots(ROOT).unwrap();
    store
        .add_crl(include_bytes!("../../tests/fixtures/crl-bundle-forged.pem"))
        .unwrap();
    assert_eq!(
        verify(&store).unwrap_err().code,
        rssig_engine::domain::ErrorCode::InvalidCrlSignature
    );
    let options = VerifyOptions::trusted_with_revocation(
        &store,
        1800000000,
        rssig_engine::RevocationPolicy::Disabled,
    );
    let verification = rssig_engine::verify_pe(IMAGE, &options).unwrap();
    let report = serde_json::to_value(verification.answer(Include::none().crls(true))).unwrap();
    assert_eq!(report["policy"]["revocation"], "none");
    let path = verification.signatures()[0].result().unwrap().path();
    let revocation = path.unwrap().revocation();
    assert_eq!(
        serde_json::to_value(revocation.status).unwrap(),
        "not_checked"
    );
    assert_eq!(revocation.method, None);
    // The forged CRL was not read, and no CRL is listed (CRL-065).
    assert!(verification.crls().is_empty());
    assert!(report.get("crls").is_none());
    assert!(!report.to_string().contains("\"crls\""));
}

/// TRUST-002, TRUST-003, TRUST-004 and TRUST-006: each committed input the
/// cases refuse reports its code and one-based entry (none for empty input)
/// and leaves the store as it was. The CLI side of each is
/// `tests/cli/trust_loading.rs`.
#[test]
fn each_refused_trust_input_reports_its_code_and_entry() {
    let fixture = |name: &str| std::fs::read(format!("../tests/fixtures/{name}")).unwrap();
    let invalid = Code::InvalidEncoding;
    for (file, kind, code, entry) in [
        ("root-bundle-bad-base64.pem", Kind::Roots, invalid, Some(1)),
        ("crl-bundle-bad-base64.pem", Kind::Crl, invalid, Some(1)),
        ("root-bundle-preamble.pem", Kind::Roots, invalid, Some(1)),
        ("crl-bundle-preamble.pem", Kind::Crl, invalid, Some(1)),
        ("root-bundle-between.pem", Kind::Roots, invalid, Some(2)),
        ("crl-bundle-between.pem", Kind::Crl, invalid, Some(2)),
        ("root-trailing.der", Kind::Roots, invalid, Some(1)),
        ("crl-trailing.crl", Kind::Crl, invalid, Some(1)),
        ("root-bundle-indented.pem", Kind::Roots, invalid, Some(2)),
        (
            "root-bundle-indented-first.pem",
            Kind::Roots,
            invalid,
            Some(1),
        ),
        (
            "root-bundle-begin-after-end.pem",
            Kind::Roots,
            invalid,
            Some(2),
        ),
        (
            "root-bundle-end-indented.pem",
            Kind::Roots,
            invalid,
            Some(1),
        ),
        ("root-bundle-body-blank.pem", Kind::Roots, invalid, Some(1)),
        (
            "root-bundle-body-formfeed.pem",
            Kind::Roots,
            invalid,
            Some(1),
        ),
        (
            "root-bundle-begin-blank-76.pem",
            Kind::Roots,
            invalid,
            Some(1),
        ),
        (
            "root-bundle-begin-blank-inner-space.pem",
            Kind::Roots,
            invalid,
            Some(1),
        ),
        (
            "root-bundle-begin-two-blank.pem",
            Kind::Roots,
            invalid,
            Some(1),
        ),
        ("root-bundle-cr.pem", Kind::Roots, invalid, Some(1)),
        (
            "root-bundle-cr-before-end.pem",
            Kind::Roots,
            invalid,
            Some(1),
        ),
        ("root-bundle-begin-long.pem", Kind::Roots, invalid, Some(1)),
        (
            "root-bundle-body-lead-254.pem",
            Kind::Roots,
            invalid,
            Some(1),
        ),
        (
            "root-bundle-begin-blank-40.pem",
            Kind::Roots,
            invalid,
            Some(1),
        ),
        (
            "root-bundle-blank-before-end.pem",
            Kind::Roots,
            invalid,
            Some(1),
        ),
        (
            "crl-bundle-blank-before-end.pem",
            Kind::Crl,
            invalid,
            Some(1),
        ),
        (
            "root-bundle-cr-line-before-end.pem",
            Kind::Roots,
            invalid,
            Some(1),
        ),
        ("root-bundle-begin-cr.pem", Kind::Roots, invalid, Some(1)),
        (
            "root-bundle-body-lead-254-cr.pem",
            Kind::Roots,
            invalid,
            Some(1),
        ),
        (
            "root-bundle-cr-before-begin.pem",
            Kind::Roots,
            invalid,
            Some(1),
        ),
        (
            "root-bundle-cr-before-second-begin.pem",
            Kind::Roots,
            invalid,
            Some(2),
        ),
        ("root-bundle-begin-text.pem", Kind::Roots, invalid, Some(1)),
        ("root-bundle-begin-dash.pem", Kind::Roots, invalid, Some(1)),
        (
            "root-bundle-begin-blank-last-wide.pem",
            Kind::Roots,
            invalid,
            Some(1),
        ),
        (
            "root-bundle-begin-blank-300.pem",
            Kind::Roots,
            invalid,
            Some(1),
        ),
        (
            "root-bundle-begin-253-crlf.pem",
            Kind::Roots,
            invalid,
            Some(1),
        ),
        (
            "root-bundle-body-lead-254-tab.pem",
            Kind::Roots,
            invalid,
            Some(1),
        ),
        (
            "root-bundle-body-blank-space.pem",
            Kind::Roots,
            invalid,
            Some(1),
        ),
        ("root-bundle-body-vt.pem", Kind::Roots, invalid, Some(1)),
        (
            "root-bundle-ff-before-begin.pem",
            Kind::Roots,
            invalid,
            Some(1),
        ),
        (
            "root-bundle-begin-blank-inner-cr.pem",
            Kind::Roots,
            invalid,
            Some(1),
        ),
        (
            "root-bundle-begin-blank-63.pem",
            Kind::Roots,
            invalid,
            Some(1),
        ),
        (
            "root-bundle-begin-blank-short-penult.pem",
            Kind::Roots,
            invalid,
            Some(1),
        ),
        (
            "root-bundle-begin-blank-blank-end.pem",
            Kind::Roots,
            invalid,
            Some(1),
        ),
        ("root-bundle-begin-ff.pem", Kind::Roots, invalid, Some(1)),
        (
            "root-bundle-begin-blank-ff.pem",
            Kind::Roots,
            invalid,
            Some(1),
        ),
        (
            "root-bundle-begin-blank-trail-ff.pem",
            Kind::Roots,
            invalid,
            Some(1),
        ),
        ("root-bundle-begin-vt.pem", Kind::Roots, invalid, Some(1)),
        ("root-bundle-unused-bits.pem", Kind::Roots, invalid, Some(1)),
        ("root-bundle-vt-between.pem", Kind::Roots, invalid, Some(2)),
        ("root-bundle-overlap.pem", Kind::Roots, invalid, Some(1)),
        ("crl-bundle-overlap.pem", Kind::Crl, invalid, Some(1)),
        ("trust-whitespace.pem", Kind::Roots, Code::EmptyInput, None),
        ("trust-whitespace.pem", Kind::Crl, Code::EmptyInput, None),
        (
            "root-v1-extensions.der",
            Kind::Roots,
            Code::UnsupportedAnchor,
            Some(1),
        ),
        (
            "root-duplicate-extension.der",
            Kind::Roots,
            Code::UnsupportedAnchor,
            Some(1),
        ),
    ] {
        // An empty store, so a block loaded before the failing one (the
        // between fixtures) would show.
        let mut store = TrustStore::default();
        let held = (0, 0, 0);
        let bytes = fixture(file);
        let error = match kind {
            Kind::Roots => store.add_roots(&bytes),
            _ => store.add_crl(&bytes),
        }
        .unwrap_err();
        assert_eq!(
            (error.kind(), error.code(), error.entry_index()),
            (kind, code, entry),
            "{file}"
        );
        assert_eq!(
            (store.root_count(), store.crl_count(), store.encoded_len()),
            held,
            "{file}"
        );
    }
}

/// TRUST-009 (TRUST-T005, owner "1 A"): a PEM block whose
/// Base64 lines are of any width, or that carries spaces and tabs after its
/// BEGIN marker, on a line of their own before the body or anywhere on a
/// body line, loads the very DER of `root.der` or `good.crl`, as one
/// block, and nothing else.
#[test]
fn a_pem_body_of_any_width_with_spaces_and_tabs_loads_its_exact_der() {
    let fixture = |name: &str| std::fs::read(format!("../tests/fixtures/{name}")).unwrap();
    let mut der = TrustStore::default();
    der.add_roots(ROOT).unwrap();
    der.add_crl(CRL).unwrap();
    for (file, kind) in [
        ("root-bundle-76.pem", Kind::Roots),
        ("crl-bundle-76.pem", Kind::Crl),
        ("root-bundle-40.pem", Kind::Roots),
        ("root-bundle-one-line.pem", Kind::Roots),
        ("root-bundle-ragged.pem", Kind::Roots),
        ("root-bundle-begin-space.pem", Kind::Roots),
        ("crl-bundle-begin-space.pem", Kind::Crl),
        ("root-bundle-body-leading-space.pem", Kind::Roots),
        ("crl-bundle-body-leading-space.pem", Kind::Crl),
        ("root-bundle-body-trailing-space.pem", Kind::Roots),
        ("crl-bundle-body-trailing-space.pem", Kind::Crl),
        ("root-bundle-body-inner-space.pem", Kind::Roots),
        ("root-bundle-begin-blank.pem", Kind::Roots),
        ("root-bundle-body-lead-253.pem", Kind::Roots),
        ("root-bundle-begin-blank-lead.pem", Kind::Roots),
        ("root-bundle-begin-blank-inner-tab.pem", Kind::Roots),
        ("root-bundle-body-cr.pem", Kind::Roots),
        ("root-bundle-body-mid-cr.pem", Kind::Roots),
        ("root-bundle-crcrlf.pem", Kind::Roots),
        ("root-bundle-crlf-begin-blank.pem", Kind::Roots),
        ("root-bundle-begin-253.pem", Kind::Roots),
        ("root-bundle-begin-blank-trail-tab.pem", Kind::Roots),
        ("root-bundle-begin-blank-trail-space.pem", Kind::Roots),
    ] {
        let mut store = TrustStore::default();
        match kind {
            Kind::Roots => {
                store.add_roots(&fixture(file)).unwrap();
                store.add_crl(CRL).unwrap();
            }
            _ => {
                store.add_roots(ROOT).unwrap();
                store.add_crl(&fixture(file)).unwrap();
            }
        }
        assert_eq!(
            (store.root_count(), store.crl_count(), store.encoded_len()),
            (der.root_count(), der.crl_count(), der.encoded_len()),
            "{file}"
        );
        assert_eq!(verify(&store).unwrap(), verify(&der).unwrap(), "{file}");
    }
}

/// CRL-065 through the library: every kind of entry point lists the CRLs the
/// store held once, in the store's order and by digest, whether it takes
/// bytes, a parsed container or RDP settings; a bundle's members add none;
/// and a verification that checks no revocation lists none.
#[test]
fn every_entry_point_lists_the_stores_crls_once() {
    use rssig_engine::{Rejection, Verification};
    const TIME: u64 = 1_800_000_000;
    const OTHER: &[u8] = include_bytes!("../../tests/fixtures/crl-unrelated-1500-entries.crl");
    const RDP: &[u8] = include_bytes!("../../tests/fixtures/good-rdp-signing-usage.rdp");
    let mut store = TrustStore::default();
    store.add_roots(ROOT).unwrap();
    // Loaded in the order that is not the order of their digests, so a list
    // sorted by digest would not pass for the store's order.
    store.add_crl(OTHER).unwrap();
    store.add_crl(CRL).unwrap();
    // Loaded again, a CRL is still held, and so listed, once, where it was.
    store.add_crl(OTHER).unwrap();
    let sha256 = |bytes: &[u8]| {
        use sha2::Digest;
        format!("{:x}", sha2::Sha256::digest(bytes))
    };
    let held = [sha256(OTHER), sha256(CRL)];
    assert!(held[0] > held[1]);
    type Verified = Result<Verification, Rejection>;
    type Entry<'a> = (&'a str, Box<dyn Fn(&VerifyOptions<'_>) -> Verified + 'a>);
    let entries: &[Entry<'_>] = &[
        (
            "verify_pe",
            Box::new(|options| rssig_engine::verify_pe(IMAGE, options)),
        ),
        (
            "verify",
            Box::new(|options| rssig_engine::verify(IMAGE, options)),
        ),
        (
            "Verifier::verify",
            Box::new(|options| rssig_engine::verify::Verifier::new(options).verify(IMAGE)),
        ),
        (
            "verify_parsed_pe",
            Box::new(|options| {
                let pe = rssig_engine::parse::Pe::parse(IMAGE).unwrap();
                rssig_engine::verify::verify_parsed_pe(pe, options)
            }),
        ),
        (
            "verify_rdp",
            Box::new(|options| rssig_engine::verify::verify_rdp(RDP, options)),
        ),
        #[cfg(feature = "appx")]
        (
            "verify_appx (a bundle)",
            Box::new(|options| {
                rssig_engine::verify_appx(
                    include_bytes!("../../tests/fixtures/good.appxbundle"),
                    options,
                )
            }),
        ),
    ];
    for (name, verify) in entries {
        let checked = verify(&VerifyOptions::trusted(&store, TIME)).unwrap();
        assert_eq!(
            checked
                .crls()
                .iter()
                .map(|crl| crl.sha256())
                .collect::<Vec<_>>(),
            held,
            "{name}"
        );
        for member in checked.bundle_members() {
            assert!(member.crls().is_empty(), "{name}");
        }
        // An answer lists them when asked to, once, as the result holds them.
        let with_crls = Include::none().crls(true);
        let answer = serde_json::to_value(checked.answer(with_crls)).unwrap();
        let listed: Vec<_> = answer["crls"]
            .as_array()
            .unwrap()
            .iter()
            .map(|crl| crl["sha256"].as_str().unwrap())
            .collect();
        assert_eq!(listed, held, "{name}");
        let json = answer.to_string();
        assert_eq!(json.matches("\"crls\":").count(), 1, "{name}");
        assert!(!json.contains("revoked_certificates"), "{name}");
        let mut unchecked = VerifyOptions::trusted(&store, TIME);
        unchecked.check_revocation = false;
        let unchecked = verify(&unchecked).unwrap();
        assert!(unchecked.crls().is_empty(), "{name}");
        assert!(
            !serde_json::to_string(&unchecked.answer(with_crls))
                .unwrap()
                .contains("\"crls\""),
            "{name}"
        );
        let integrity = verify(&VerifyOptions::integrity_only(TIME)).unwrap();
        assert!(integrity.crls().is_empty(), "{name}");
    }
}

/// PATH-045, PATH-049, TRUST-003: which reader refuses a malformed unique
/// identifier. The decoder reads first and refuses a constructed field, one
/// that is no BIT STRING, one after the extensions, a repeated field and one
/// out of order; the path builder refuses a set unused bit.
#[test]
fn a_unique_identifier_is_refused_where_it_is_first_read() {
    /// The file once for each place that holds `written`, with that one
    /// replaced.
    fn changed(name: &str, written: [u8; 4], field: [u8; 4]) -> Vec<Vec<u8>> {
        let bytes = std::fs::read(format!("../tests/fixtures/{name}")).unwrap();
        (0..bytes.len() - 3)
            .filter(|at| bytes[*at..at + 4] == written)
            .map(|at| {
                let mut copy = bytes.clone();
                copy[at..at + 4].copy_from_slice(&field);
                copy
            })
            .collect()
    }
    let mut trusted = TrustStore::default();
    trusted
        .add_roots(include_bytes!("../../tests/fixtures/path-root.der"))
        .unwrap();
    let options = VerifyOptions::trusted(&trusted, 1800000000);
    let first = (Code::InvalidEncoding, "malformed_cms", "cms");
    let builder = (
        Code::UnsupportedAnchor,
        "certificate_chain_invalid",
        "certificate_chain",
    );
    for (field, (load, code, stage)) in [
        // Constructed, and eight unused bits.
        ([0xa1, 2, 0, 1], first),
        ([0x81, 2, 8, 1], first),
        // One unused bit, set.
        ([0x81, 2, 1, 1], builder),
    ] {
        let roots = changed("root-unique-id.der", [0x81, 2, 0, 1], field);
        assert_eq!(roots.len(), 1);
        let error = TrustStore::default().add_roots(&roots[0]).unwrap_err();
        assert_eq!(error.code(), load, "{field:02x?}");
        // The signer and the intermediate.
        let files = changed("good-path-unique-ids.exe", [0x81, 2, 0, 1], field);
        assert_eq!(files.len(), 2);
        for file in files {
            let error = rssig_engine::verify_pe(&file, &options).unwrap_err();
            let error = serde_json::to_value(error.error()).unwrap();
            assert_eq!(error["code"], code, "{field:02x?}: {error}");
            assert_eq!(error["stage"], stage, "{field:02x?}: {error}");
        }
    }
    // The first field moved behind the next `fields` of its certificate.
    let moved = |name: &str, fields: usize| -> Vec<Vec<u8>> {
        let bytes = std::fs::read(format!("../tests/fixtures/{name}")).unwrap();
        (0..bytes.len() - 3)
            .filter(|at| bytes[*at..at + 4] == [0x81, 2, 0, 1])
            .map(|at| {
                let mut end = at + 4;
                for _ in 0..fields {
                    end += match bytes[end + 1] {
                        0x82 => 4 + usize::from(bytes[end + 2]) * 256 + usize::from(bytes[end + 3]),
                        0x81 => 3 + usize::from(bytes[end + 2]),
                        short => 2 + usize::from(short),
                    };
                }
                let mut copy = bytes.clone();
                copy[at..end].rotate_left(4);
                copy
            })
            .collect()
    };
    let root = &moved("root-unique-id.der", 1)[0];
    let error = TrustStore::default().add_roots(root).unwrap_err();
    assert_eq!(error.code(), first.0, "after the extensions");
    let good = "good-path-unique-ids.exe";
    for (what, files, (_, code, stage)) in [
        ("after the extensions", moved(good, 2), first),
        ("out of order", moved(good, 1), first),
        (
            "repeated",
            changed(good, [0x81, 2, 0, 1], [0x82, 2, 0, 1]),
            first,
        ),
    ] {
        assert_eq!(files.len(), 2);
        for file in files {
            let error = rssig_engine::verify_pe(&file, &options).unwrap_err();
            let error = serde_json::to_value(error.error()).unwrap();
            assert_eq!(error["code"], code, "{what}: {error}");
            assert_eq!(error["stage"], stage, "{what}: {error}");
        }
    }
    // A certificate's extensions made a constructed `[1]`: first in the
    // file's own set, then in its timestamp token's.
    let files = changed(
        "good-rfc3161.exe",
        [0xa3, 0x42, 0x30, 0x40],
        [0xa1, 0x42, 0x30, 0x40],
    );
    let found: Vec<_> = files
        .iter()
        .map(|file| {
            let error = rssig_engine::verify_pe(file, &options).unwrap_err();
            let error = serde_json::to_value(error.error()).unwrap();
            [error["code"].clone(), error["stage"].clone()]
        })
        .collect();
    assert_eq!(
        found,
        [["malformed_cms", "cms"], ["invalid_timestamp", "timestamp"]]
    );
}
