use super::support::*;

#[test]
fn cab_trusted() {
    let output = run_fixture(
        "good.cab",
        &[
            "verify",
            "--no-system-roots",
            "--roots",
            "fixtures/root.der",
            "--crl",
            "fixtures/good.crl",
            "--time",
            "1800000000",
        ],
    );
    expect_success(&output);
    let bundle = output.success();
    assert_eq!(bundle.format, "cab_authenticode");
    assert!(
        bundle
            .signatures
            .iter()
            .all(|s| s.image_digest.is_none() && s.package_digest.is_some())
    );
}

#[test]
fn cab_integrity() {
    let output = run_fixture(
        "good.cab",
        &["verify", "--integrity-only", "--time", "1800000000"],
    );
    expect_success(&output);
    let bundle = output.success();
    assert_eq!(bundle.format, "cab_authenticode");
    assert!(
        bundle
            .signatures
            .iter()
            .all(|s| s.image_digest.is_none() && s.package_digest.is_some())
    );
}

#[test]
fn cab_sha384() {
    let output = run_fixture(
        "good-cab-sha384.cab",
        &[
            "verify",
            "--no-system-roots",
            "--roots",
            "fixtures/root.der",
            "--crl",
            "fixtures/good.crl",
            "--time",
            "1800000000",
        ],
    );
    expect_success(&output);
    let bundle = output.success();
    assert_eq!(bundle.format, "cab_authenticode");
    assert!(
        bundle
            .signatures
            .iter()
            .all(|s| s.image_digest.is_none() && s.package_digest.is_some())
    );
}

#[test]
fn cab_sha512() {
    let output = run_fixture(
        "good-cab-sha512.cab",
        &[
            "verify",
            "--no-system-roots",
            "--roots",
            "fixtures/root.der",
            "--crl",
            "fixtures/good.crl",
            "--time",
            "1800000000",
        ],
    );
    expect_success(&output);
    let bundle = output.success();
    assert_eq!(bundle.format, "cab_authenticode");
    assert!(
        bundle
            .signatures
            .iter()
            .all(|s| s.image_digest.is_none() && s.package_digest.is_some())
    );
}

#[test]
fn cab_sha1_denied() {
    let output = run_fixture(
        "legacy-cab-sha1.cab",
        &[
            "verify",
            "--no-system-roots",
            "--roots",
            "fixtures/root.der",
            "--crl",
            "fixtures/good.crl",
            "--time",
            "1800000000",
        ],
    );
    expect_failure(
        &output,
        1,
        "weak_algorithm",
        "Weak algorithm disallowed",
        Some("package_digest"),
        None,
    );
}

#[test]
fn cab_sha1_allowed() {
    let output = run_fixture(
        "legacy-cab-sha1.cab",
        &[
            "verify",
            "--no-system-roots",
            "--roots",
            "fixtures/root.der",
            "--crl",
            "fixtures/good.crl",
            "--time",
            "1800000000",
            "--allow-sha1",
        ],
    );
    expect_success(&output);
    let bundle = output.success();
    assert_eq!(bundle.format, "cab_authenticode");
    assert!(
        bundle
            .signatures
            .iter()
            .all(|s| s.image_digest.is_none() && s.package_digest.is_some())
    );
}

#[test]
fn cab_nested() {
    let output = run_fixture(
        "good-cab-nested.cab",
        &[
            "verify",
            "--no-system-roots",
            "--roots",
            "fixtures/root.der",
            "--crl",
            "fixtures/good.crl",
            "--time",
            "1800000000",
        ],
    );
    expect_success(&output);
    let bundle = output.success();
    assert_eq!(bundle.format, "cab_authenticode");
    assert!(
        bundle
            .signatures
            .iter()
            .all(|s| s.image_digest.is_none() && s.package_digest.is_some())
    );
}

#[test]
fn cab_rfc3161() {
    let output = run_fixture(
        "good-cab-rfc3161.cab",
        &[
            "verify",
            "--no-system-roots",
            "--roots",
            "fixtures/root.der",
            "--crl",
            "fixtures/good.crl",
            "--time",
            "1800000000",
        ],
    );
    expect_success(&output);
    let bundle = output.success();
    assert_eq!(bundle.format, "cab_authenticode");
    assert!(
        bundle
            .signatures
            .iter()
            .all(|s| s.image_digest.is_none() && s.package_digest.is_some())
    );
}

#[test]
fn cab_countersignature() {
    let output = run_fixture(
        "good-cab-countersignature.cab",
        &[
            "verify",
            "--no-system-roots",
            "--roots",
            "fixtures/root.der",
            "--crl",
            "fixtures/good.crl",
            "--time",
            "1800000000",
        ],
    );
    expect_success(&output);
    let bundle = output.success();
    assert_eq!(bundle.format, "cab_authenticode");
    assert!(
        bundle
            .signatures
            .iter()
            .all(|s| s.image_digest.is_none() && s.package_digest.is_some())
    );
}

#[test]
fn cab_digest() {
    let output = run_fixture(
        "bad-cab-digest.cab",
        &[
            "verify",
            "--no-system-roots",
            "--roots",
            "fixtures/root.der",
            "--crl",
            "fixtures/good.crl",
            "--time",
            "1800000000",
        ],
    );
    expect_failure(
        &output,
        1,
        "cab_digest_mismatch",
        "CAB digest mismatch",
        Some("package_digest"),
        None,
    );
}

#[test]
fn cab_cms_signature() {
    let output = run_fixture(
        "bad-cab-cms-signature.cab",
        &[
            "verify",
            "--no-system-roots",
            "--roots",
            "fixtures/root.der",
            "--crl",
            "fixtures/good.crl",
            "--time",
            "1800000000",
        ],
    );
    expect_failure(
        &output,
        1,
        "invalid_signature",
        "Invalid signature",
        Some("cms"),
        None,
    );
}

#[test]
fn cab_timestamp_imprint() {
    let output = run_fixture(
        "bad-cab-timestamp-imprint.cab",
        &[
            "verify",
            "--no-system-roots",
            "--roots",
            "fixtures/root.der",
            "--crl",
            "fixtures/good.crl",
            "--time",
            "1800000000",
        ],
    );
    expect_failure(
        &output,
        1,
        "timestamp_imprint_mismatch",
        "Timestamp imprint mismatch",
        Some("timestamp"),
        None,
    );
}

#[test]
fn cab_malformed_cms() {
    let output = run_fixture(
        "bad-cab-malformed-cms.cab",
        &[
            "verify",
            "--no-system-roots",
            "--roots",
            "fixtures/root.der",
            "--crl",
            "fixtures/good.crl",
            "--time",
            "1800000000",
        ],
    );
    expect_failure(
        &output,
        1,
        "malformed_cms",
        "Malformed CMS data",
        Some("cms"),
        None,
    );
}

#[test]
fn cab_wrong_sip() {
    let output = run_fixture(
        "bad-cab-sip.cab",
        &[
            "verify",
            "--no-system-roots",
            "--roots",
            "fixtures/root.der",
            "--crl",
            "fixtures/good.crl",
            "--time",
            "1800000000",
        ],
    );
    expect_failure(
        &output,
        1,
        "malformed_cms",
        "Malformed CMS data",
        Some("cms"),
        None,
    );
}

#[test]
fn cab_unsigned() {
    let output = run_fixture(
        "unsigned.cab",
        &[
            "verify",
            "--no-system-roots",
            "--roots",
            "fixtures/root.der",
            "--crl",
            "fixtures/good.crl",
            "--time",
            "1800000000",
        ],
    );
    expect_failure(
        &output,
        1,
        "unsigned",
        "Missing embedded signature",
        Some("cab"),
        None,
    );
}

#[test]
fn cab_flags() {
    let output = run_fixture(
        "bad-cab-flags.cab",
        &[
            "verify",
            "--no-system-roots",
            "--roots",
            "fixtures/root.der",
            "--crl",
            "fixtures/good.crl",
            "--time",
            "1800000000",
        ],
    );
    expect_failure(
        &output,
        1,
        "invalid_cab",
        "Invalid CAB container",
        Some("cab"),
        None,
    );
}

#[test]
fn cab_reserve() {
    let output = run_fixture(
        "bad-cab-reserve.cab",
        &[
            "verify",
            "--no-system-roots",
            "--roots",
            "fixtures/root.der",
            "--crl",
            "fixtures/good.crl",
            "--time",
            "1800000000",
        ],
    );
    expect_failure(
        &output,
        1,
        "invalid_cab",
        "Invalid CAB container",
        Some("cab"),
        None,
    );
}

#[test]
fn cab_offset() {
    let output = run_fixture(
        "bad-cab-offset.cab",
        &[
            "verify",
            "--no-system-roots",
            "--roots",
            "fixtures/root.der",
            "--crl",
            "fixtures/good.crl",
            "--time",
            "1800000000",
        ],
    );
    expect_failure(
        &output,
        1,
        "invalid_cab",
        "Invalid CAB container",
        Some("cab"),
        None,
    );
}

#[test]
fn cab_folder_offset() {
    let output = run_fixture(
        "bad-cab-folder-offset.cab",
        &[
            "verify",
            "--no-system-roots",
            "--roots",
            "fixtures/root.der",
            "--crl",
            "fixtures/good.crl",
            "--time",
            "1800000000",
        ],
    );
    expect_failure(
        &output,
        1,
        "invalid_cab",
        "Invalid CAB container",
        Some("cab"),
        None,
    );
}

#[test]
fn cab_trailing() {
    let output = run_fixture(
        "bad-cab-trailing.cab",
        &[
            "verify",
            "--no-system-roots",
            "--roots",
            "fixtures/root.der",
            "--crl",
            "fixtures/good.crl",
            "--time",
            "1800000000",
        ],
    );
    expect_failure(
        &output,
        1,
        "invalid_cab",
        "Invalid CAB container",
        Some("cab"),
        None,
    );
}

#[test]
fn cab_truncated() {
    let output = run_fixture(
        "bad-cab-truncated.cab",
        &[
            "verify",
            "--no-system-roots",
            "--roots",
            "fixtures/root.der",
            "--crl",
            "fixtures/good.crl",
            "--time",
            "1800000000",
        ],
    );
    expect_failure(
        &output,
        1,
        "invalid_cab",
        "Invalid CAB container",
        Some("cab"),
        None,
    );
}

#[test]
fn cab_revoked() {
    let output = run_fixture(
        "good.cab",
        &[
            "verify",
            "--no-system-roots",
            "--roots",
            "fixtures/root.der",
            "--crl",
            "fixtures/revoked.crl",
            "--time",
            "1800000000",
        ],
    );
    expect_failure(
        &output,
        1,
        "certificate_revoked",
        "Certificate revoked",
        Some("revocation"),
        None,
    );
}

#[test]
fn cab_untrusted() {
    let output = run_fixture(
        "good.cab",
        &[
            "verify",
            "--no-system-roots",
            "--roots",
            "fixtures/unrelated-root.der",
            "--no-revocation",
            "--time",
            "1800000000",
        ],
    );
    expect_failure(
        &output,
        1,
        "untrusted_root",
        "Untrusted root certificate",
        Some("certificate_chain"),
        None,
    );
}

#[test]
fn cab_digest_fixture_only_changes_payload() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let mut good = std::fs::read(dir.join("good.cab")).unwrap();
    good[96] ^= 1;
    assert_eq!(good, std::fs::read(dir.join("bad-cab-digest.cab")).unwrap());
}

#[test]
fn cab_independent_jsign() {
    let output = run_fixture("cab-independent-jsign.cab", INTEGRITY);
    expect_success(&output);
    assert_eq!(output.success().format, "cab_authenticode");
    let signature = &output.success().signatures[0];
    assert!(!signature.chain_trusted);
    assert!(!signature.revocation_checked);
    let digest = signature.package_digest.as_ref().unwrap();
    assert_eq!(digest.expected, digest.computed);
    assert_eq!(
        signature.certificate.subject.common_names,
        ["rssig independent MSI test signer"]
    );
}
#[test]
fn cab_independent_tampered() {
    let output = run_fixture("bad-cab-independent-digest.cab", INTEGRITY);
    expect_failure(
        &output,
        1,
        "cab_digest_mismatch",
        "CAB digest mismatch",
        Some("package_digest"),
        None,
    );
    let digest = &output.json["results"][0]["error"]["details"]["digest"];
    assert_eq!(digest["algorithm"], "Sha256");
    assert_ne!(digest["expected"], digest["computed"]);
}

#[test]
fn cab_unsigned_no_reserve() {
    let output = run_fixture("unsigned-cab-no-reserve.cab", TRUSTED);
    expect_failure(
        &output,
        1,
        "unsigned",
        "Missing embedded signature",
        Some("cab"),
        Some("CAB has no signature reserve"),
    );
    assert_eq!(
        output.json["results"][0]["error"]["message"],
        "CAB has no signature reserve"
    );
    assert_eq!(
        output.json["results"][0]["error"]["details"],
        serde_json::json!({})
    );
}

#[test]
fn cab_no_reserve_trailing() {
    let output = run_fixture("bad-cab-no-reserve-trailing.cab", TRUSTED);
    expect_failure(
        &output,
        1,
        "invalid_cab",
        "Invalid CAB container",
        Some("cab"),
        Some("trailing data after unsigned CAB"),
    );
    assert_eq!(
        output.json["results"][0]["error"]["message"],
        "trailing data after unsigned CAB"
    );
    assert_eq!(
        output.json["results"][0]["error"]["details"],
        serde_json::json!({})
    );
}

#[test]
fn cab_no_reserve_trailing_fixture_only_appends_one_byte() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let mut unsigned = std::fs::read(dir.join("unsigned-cab-no-reserve.cab")).unwrap();
    assert_eq!(&unsigned[30..32], &[0, 0]);
    assert_eq!(unsigned.len(), 74);
    unsigned.push(0);
    assert_eq!(
        unsigned,
        std::fs::read(dir.join("bad-cab-no-reserve-trailing.cab")).unwrap()
    );
}

#[test]
fn cab_unsigned_folder_reserve() {
    let output = run_fixture("unsigned-cab-folder-reserve.cab", TRUSTED);
    expect_failure(
        &output,
        1,
        "unsigned",
        "Missing embedded signature",
        Some("cab"),
        Some("CAB has no signature reserve"),
    );
    assert_eq!(
        output.json["results"][0]["error"]["details"],
        serde_json::json!({})
    );
}

#[test]
fn cab_unsigned_zero_reserve_sizes() {
    let output = run_fixture("unsigned-cab-zero-reserve-sizes.cab", TRUSTED);
    expect_failure(
        &output,
        1,
        "unsigned",
        "Missing embedded signature",
        Some("cab"),
        Some("CAB has no signature reserve"),
    );
    assert_eq!(
        output.json["results"][0]["error"]["details"],
        serde_json::json!({})
    );
}

/// The zero-sizes fixture is the no-reserve one with the reserve flag and
/// four zero reserve-size bytes inserted, and offsets moved to match.
#[test]
fn cab_zero_reserve_sizes_fixture_differs_from_no_reserve_only_by_the_sizes() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let read = |name: &str| std::fs::read(dir.join(name)).unwrap();
    let no_reserve = read("unsigned-cab-no-reserve.cab");
    let zero = read("unsigned-cab-zero-reserve-sizes.cab");
    assert_eq!(zero.len(), 78);
    assert_eq!(&zero[30..32], &4u16.to_le_bytes(), "cfhdrRESERVE_PRESENT");
    assert_eq!(&zero[36..40], &[0; 4], "cbCFHeader, cbCFFolder, cbCFData");
    assert_eq!(&zero[8..12], &78u32.to_le_bytes(), "cbCabinet");
    assert_eq!(&zero[16..20], &48u32.to_le_bytes(), "coffFiles");
    assert_eq!(&zero[40..44], &66u32.to_le_bytes(), "coffCabStart");
    let mut expected = no_reserve.clone();
    expected[8..12].copy_from_slice(&zero[8..12]);
    expected[16..20].copy_from_slice(&zero[16..20]);
    expected[30..32].copy_from_slice(&zero[30..32]);
    expected[36..40].copy_from_slice(&zero[40..44]);
    let mut stripped = zero.clone();
    stripped.drain(36..40);
    assert_eq!(stripped, expected);
}

#[test]
fn cab_reserve_sizes_outside_cabinet() {
    let output = run_fixture("bad-cab-reserve-sizes-outside.cab", TRUSTED);
    expect_failure(
        &output,
        1,
        "invalid_cab",
        "Invalid CAB container",
        Some("cab"),
        Some("CAB reserve sizes lie outside cbCabinet"),
    );
    assert_eq!(
        output.json["results"][0]["error"]["details"],
        serde_json::json!({})
    );
}

/// The bad fixture is the folder-reserve one cut at byte 38, with cbCabinet
/// set to match, so cbCFHeader (zero) is inside it but cbCFFolder and
/// cbCFData are not.
#[test]
fn cab_reserve_sizes_outside_fixture_cuts_the_folder_reserve_one() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let read = |name: &str| std::fs::read(dir.join(name)).unwrap();
    let mut expected = read("unsigned-cab-folder-reserve.cab");
    expected.truncate(38);
    expected[8..12].copy_from_slice(&38u32.to_le_bytes());
    let bad = read("bad-cab-reserve-sizes-outside.cab");
    assert_eq!(&bad[36..38], &[0, 0], "cbCFHeader");
    assert_eq!(bad, expected);
}

#[test]
fn cab_folder_reserve_trailing() {
    let output = run_fixture("bad-cab-folder-reserve-trailing.cab", TRUSTED);
    expect_failure(
        &output,
        1,
        "invalid_cab",
        "Invalid CAB container",
        Some("cab"),
        Some("trailing data after unsigned CAB"),
    );
    assert_eq!(
        output.json["results"][0]["error"]["details"],
        serde_json::json!({})
    );
}

/// The folder-reserve fixture is the no-reserve one with only the reserve
/// sizes (cbCFHeader = 0, cbCFFolder = 4, cbCFData = 0) and a
/// four-byte per-folder reserve inserted, and offsets moved to match; its
/// bad counterpart only appends one byte.
#[test]
fn cab_folder_reserve_fixtures_differ_from_no_reserve_only_by_the_folder_reserve() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let read = |name: &str| std::fs::read(dir.join(name)).unwrap();
    let no_reserve = read("unsigned-cab-no-reserve.cab");
    let mut folder = read("unsigned-cab-folder-reserve.cab");
    assert_eq!(folder.len(), 82);
    assert_eq!(&folder[30..32], &4u16.to_le_bytes(), "cfhdrRESERVE_PRESENT");
    assert_eq!(
        &folder[36..40],
        &[0, 0, 4, 0],
        "cbCFHeader, cbCFFolder, cbCFData"
    );
    assert_eq!(&folder[48..52], &[0; 4], "per-folder reserve");
    assert_eq!(&folder[8..12], &82u32.to_le_bytes(), "cbCabinet");
    assert_eq!(&folder[16..20], &52u32.to_le_bytes(), "coffFiles");
    assert_eq!(&folder[40..44], &70u32.to_le_bytes(), "coffCabStart");
    let mut expected = no_reserve.clone();
    expected[8..12].copy_from_slice(&folder[8..12]);
    expected[16..20].copy_from_slice(&folder[16..20]);
    expected[30..32].copy_from_slice(&folder[30..32]);
    expected[36..40].copy_from_slice(&folder[40..44]);
    let mut stripped = folder.clone();
    stripped.drain(48..52);
    stripped.drain(36..40);
    assert_eq!(stripped, expected);
    folder.push(0);
    assert_eq!(folder, read("bad-cab-folder-reserve-trailing.cab"));
}

#[test]
fn cab_framing_failure_precedes_digest_failure() {
    let output = run_fixture("bad-cab-framing-and-digest.cab", super::support::TRUSTED);
    expect_failure(
        &output,
        1,
        "malformed_cms",
        "Malformed CMS data",
        Some("cms"),
        Some("invalid trailing data in CAB signature"),
    );
    let error = &output.json["results"][0]["error"];
    assert_eq!(error["details"], serde_json::json!({}));
    assert_eq!(
        error["causes"],
        serde_json::json!(["invalid trailing data in CAB signature"])
    );
}
