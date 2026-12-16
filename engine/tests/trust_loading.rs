#![cfg(feature = "verify-core")]
#[path = "common/crosscheck.rs"]
mod crosscheck;
use rssig_engine::{
    TrustLoadErrorCode as Code, TrustLoadErrorKind as Kind, TrustStore, VerifyOptions,
};

const IMAGE: &[u8] = include_bytes!("../../tests/fixtures/good-pe64.exe");
const ROOT: &[u8] = include_bytes!("../../tests/fixtures/root.der");
const CRL: &[u8] = include_bytes!("../../tests/fixtures/good.crl");

fn verify(
    store: &TrustStore,
) -> Result<serde_json::Value, rssig_engine::domain::VerificationError> {
    rssig_engine::verify_pe(IMAGE, &VerifyOptions::trusted(store, 1800000000))
        .map(|report| serde_json::to_value(report).unwrap())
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
    let trust = &before["signatures"][0]["trust"];
    assert_eq!(trust["chain"][1]["der_hex"], hex(ROOT));
    // A CRL is named by the digest of the bytes it was loaded from (CRL-065).
    use sha2::Digest;
    assert_eq!(before["crls"].as_array().unwrap().len(), 1);
    assert_eq!(
        before["crls"][0]["sha256"],
        hex(sha2::Sha256::digest(CRL).as_slice())
    );
    assert_eq!(before["crls"][0]["role"], "supplied");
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
    let report = serde_json::to_value(rssig_engine::verify_pe(IMAGE, &options).unwrap()).unwrap();
    let sig = &report["signatures"][0];
    assert_eq!(sig["revocation_checked"], false);
    assert_eq!(sig["trust"]["revocation"]["status"], "not_checked");
    // The forged CRL was not read, and no CRL is listed (CRL-065).
    assert!(report.get("crls").is_none());
    assert!(sig["trust"]["revocation"].get("crls").is_none());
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
        ("root-bundle-76.pem", Kind::Roots, invalid, Some(1)),
        ("crl-bundle-76.pem", Kind::Crl, invalid, Some(1)),
        ("root-bundle-begin-space.pem", Kind::Roots, invalid, Some(1)),
        (
            "root-bundle-body-leading-space.pem",
            Kind::Roots,
            invalid,
            Some(1),
        ),
        (
            "root-bundle-body-trailing-space.pem",
            Kind::Roots,
            invalid,
            Some(1),
        ),
        ("crl-bundle-begin-space.pem", Kind::Crl, invalid, Some(1)),
        (
            "crl-bundle-body-leading-space.pem",
            Kind::Crl,
            invalid,
            Some(1),
        ),
        (
            "crl-bundle-body-trailing-space.pem",
            Kind::Crl,
            invalid,
            Some(1),
        ),
        ("trust-whitespace.pem", Kind::Roots, Code::EmptyInput, None),
        ("trust-whitespace.pem", Kind::Crl, Code::EmptyInput, None),
        (
            "root-v1-extensions.der",
            Kind::Roots,
            Code::UnsupportedAnchor,
            Some(1),
        ),
        (
            "root-unique-id.der",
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

/// CRL-065 through the library: every kind of entry point lists the CRLs the
/// store held once, in the store's order and by digest, whether it takes
/// bytes, a parsed container or RDP settings; a bundle's members add none;
/// and a verification that checks no revocation lists none.
#[test]
fn every_entry_point_lists_the_stores_crls_once() {
    use rssig_engine::{VerificationBundle, VerificationError};
    const TIME: u64 = 1_800_000_000;
    const OTHER: &[u8] = include_bytes!("../../tests/fixtures/crl-unrelated-1500-entries.crl");
    const RDP: &[u8] = include_bytes!("../../tests/fixtures/good-rdp-remote-auth.rdp");
    let mut store = TrustStore::default();
    store.add_roots(ROOT).unwrap();
    store.add_crl(CRL).unwrap();
    store.add_crl(OTHER).unwrap();
    // Loaded again, a CRL is still held, and so listed, once.
    store.add_crl(CRL).unwrap();
    let sha256 = |bytes: &[u8]| {
        use sha2::Digest;
        format!("{:x}", sha2::Sha256::digest(bytes))
    };
    let held = [sha256(CRL), sha256(OTHER)];
    type Verified = Result<VerificationBundle, VerificationError>;
    type Entry<'a> = (&'a str, Box<dyn Fn(&VerifyOptions<'_>) -> Verified + 'a>);
    let mut entries: Vec<Entry<'_>> = vec![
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
    ];
    #[cfg(feature = "appx")]
    entries.push((
        "verify_appx (a bundle)",
        Box::new(|options| {
            rssig_engine::verify_appx(
                include_bytes!("../../tests/fixtures/good.appxbundle"),
                options,
            )
        }),
    ));
    for (name, verify) in &entries {
        let checked = verify(&VerifyOptions::trusted(&store, TIME)).unwrap();
        assert_eq!(
            checked
                .crls
                .iter()
                .map(|crl| crl.sha256.as_str())
                .collect::<Vec<_>>(),
            held,
            "{name}"
        );
        let json = serde_json::to_string(&checked).unwrap();
        assert_eq!(json.matches("\"crls\":").count(), 1, "{name}");
        assert!(!json.contains("revoked_certificates"), "{name}");
        let mut unchecked = VerifyOptions::trusted(&store, TIME);
        unchecked.check_revocation = false;
        let unchecked = verify(&unchecked).unwrap();
        assert!(unchecked.crls.is_empty(), "{name}");
        assert!(
            !serde_json::to_string(&unchecked)
                .unwrap()
                .contains("\"crls\""),
            "{name}"
        );
        let integrity = verify(&VerifyOptions::integrity_only(TIME)).unwrap();
        assert!(integrity.crls.is_empty(), "{name}");
    }
}
