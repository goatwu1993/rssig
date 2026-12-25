use super::support::*;
use rssig_engine::domain::{PolicyRevocation, PolicyTrust};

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
    assert_eq!(bundle.format.as_str(), "cab_authenticode");
    assert!(bundle.signatures.iter().all(|s| {
        s.digests
            .as_ref()
            .is_some_and(|d| d.image.is_none() && d.package.is_some())
    }));
}

#[test]
fn cab_integrity() {
    let output = run_fixture(
        "good.cab",
        &["verify", "--integrity-only", "--time", "1800000000"],
    );
    expect_success(&output);
    let bundle = output.success();
    assert_eq!(bundle.format.as_str(), "cab_authenticode");
    assert!(bundle.signatures.iter().all(|s| {
        s.digests
            .as_ref()
            .is_some_and(|d| d.image.is_none() && d.package.is_some())
    }));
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
    assert_eq!(bundle.format.as_str(), "cab_authenticode");
    assert!(bundle.signatures.iter().all(|s| {
        s.digests
            .as_ref()
            .is_some_and(|d| d.image.is_none() && d.package.is_some())
    }));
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
    assert_eq!(bundle.format.as_str(), "cab_authenticode");
    assert!(bundle.signatures.iter().all(|s| {
        s.digests
            .as_ref()
            .is_some_and(|d| d.image.is_none() && d.package.is_some())
    }));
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
    assert_eq!(bundle.format.as_str(), "cab_authenticode");
    assert!(bundle.signatures.iter().all(|s| {
        s.digests
            .as_ref()
            .is_some_and(|d| d.image.is_none() && d.package.is_some())
    }));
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
    assert_eq!(bundle.format.as_str(), "cab_authenticode");
    assert!(bundle.signatures.iter().all(|s| {
        s.digests
            .as_ref()
            .is_some_and(|d| d.image.is_none() && d.package.is_some())
    }));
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
    assert_eq!(bundle.format.as_str(), "cab_authenticode");
    assert!(bundle.signatures.iter().all(|s| {
        s.digests
            .as_ref()
            .is_some_and(|d| d.image.is_none() && d.package.is_some())
    }));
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
    assert_eq!(bundle.format.as_str(), "cab_authenticode");
    assert!(bundle.signatures.iter().all(|s| {
        s.digests
            .as_ref()
            .is_some_and(|d| d.image.is_none() && d.package.is_some())
    }));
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
    assert_eq!(output.success().format.as_str(), "cab_authenticode");
    let policy = &output.success().policy;
    assert_eq!(policy.trust, PolicyTrust::None);
    assert_eq!(policy.revocation, PolicyRevocation::None);
    let signature = &output.success().signatures[0];
    assert!(signature.verified);
    let digests = signature.digests.as_ref().unwrap();
    assert!(!digests.package.as_ref().unwrap().value.is_empty());
    let verification = verify_library_as("cab-independent-jsign.cab", INTEGRITY).unwrap();
    assert_eq!(
        verification
            .verified()
            .next()
            .unwrap()
            .signer()
            .subject()
            .common_names,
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
    assert_eq!(digest["algorithm"], "sha256");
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

/// An unsigned cabinet's tables are walked before `unsigned` (CAB-T005):
/// each malformation is `invalid_cab` at `cab` with the signed walk's
/// message and empty details.
fn expect_unsigned_walk_rejects(fixture: &str, message: &str) {
    let output = run_fixture(fixture, TRUSTED);
    expect_failure(
        &output,
        1,
        "invalid_cab",
        "Invalid CAB container",
        Some("cab"),
        Some(message),
    );
    let error = &output.json["results"][0]["error"];
    assert_eq!(error["message"], message);
    assert_eq!(error["details"], serde_json::json!({}));
}

fn expect_unsigned_without_reserve(fixture: &str) {
    let output = run_fixture(fixture, TRUSTED);
    expect_failure(
        &output,
        1,
        "unsigned",
        "Missing embedded signature",
        Some("cab"),
        Some("CAB has no signature reserve"),
    );
    let error = &output.json["results"][0]["error"];
    assert_eq!(error["message"], "CAB has no signature reserve");
    assert_eq!(error["details"], serde_json::json!({}));
}

#[test]
fn cab_unsigned_folder_reserve_128() {
    expect_unsigned_without_reserve("unsigned-cab-folder-reserve-128.cab");
}

#[test]
fn cab_unsigned_data_reserve() {
    expect_unsigned_without_reserve("unsigned-cab-data-reserve.cab");
}

#[test]
fn cab_unsigned_folder_table() {
    expect_unsigned_walk_rejects(
        "bad-cab-unsigned-folder-table.cab",
        "invalid CAB folder table or file offset",
    );
}

#[test]
fn cab_unsigned_file_table() {
    expect_unsigned_walk_rejects(
        "bad-cab-unsigned-file-table.cab",
        "truncated CAB file entry",
    );
}

#[test]
fn cab_unsigned_data_table() {
    expect_unsigned_walk_rejects(
        "bad-cab-unsigned-data-table.cab",
        "truncated CAB data header",
    );
}

#[test]
fn cab_unsigned_data_block() {
    expect_unsigned_walk_rejects(
        "bad-cab-unsigned-data-block.cab",
        "CAB data block exceeds cabinet bounds",
    );
}

#[test]
fn cab_unsigned_no_files() {
    expect_unsigned_walk_rejects(
        "bad-cab-unsigned-no-files.cab",
        "empty CAB containers are unsupported",
    );
}

#[test]
fn cab_unsigned_empty() {
    expect_unsigned_walk_rejects(
        "bad-cab-unsigned-empty.cab",
        "empty CAB containers are unsupported",
    );
}

#[test]
fn cab_unsigned_file_offset() {
    expect_unsigned_walk_rejects(
        "bad-cab-unsigned-file-offset.cab",
        "invalid CAB folder table or file offset",
    );
}

#[test]
fn cab_unsigned_data_offset() {
    expect_unsigned_walk_rejects(
        "bad-cab-unsigned-data-offset.cab",
        "noncontiguous or invalid CAB folder data offset",
    );
}

#[test]
fn cab_unsigned_split_block() {
    expect_unsigned_walk_rejects(
        "bad-cab-unsigned-split-block.cab",
        "invalid or split CAB data block",
    );
}

#[test]
fn cab_unsigned_file_folder() {
    expect_unsigned_walk_rejects(
        "bad-cab-unsigned-file-folder.cab",
        "invalid or split CAB file folder index",
    );
}

#[test]
fn cab_unsigned_file_bounds() {
    expect_unsigned_walk_rejects(
        "bad-cab-unsigned-file-bounds.cab",
        "CAB file exceeds folder bounds",
    );
}

#[test]
fn cab_unsigned_file_name() {
    expect_unsigned_walk_rejects("bad-cab-unsigned-file-name.cab", "empty CAB file name");
}

#[test]
fn cab_unsigned_unaccounted() {
    expect_unsigned_walk_rejects(
        "bad-cab-unsigned-unaccounted.cab",
        "unaccounted data inside CAB",
    );
}

#[test]
fn cab_unsigned_folder_reserve_overrun() {
    expect_unsigned_walk_rejects(
        "bad-cab-unsigned-folder-reserve-overrun.cab",
        "invalid CAB folder table or file offset",
    );
}

#[test]
fn cab_unsigned_data_reserve_overrun() {
    expect_unsigned_walk_rejects(
        "bad-cab-unsigned-data-reserve-overrun.cab",
        "truncated CAB data header",
    );
}

/// Each bad unsigned-table fixture is its good counterpart changed only at
/// the field its case names, so it fails for that field and no other; the
/// empty one is the no-reserve header alone with its counts and offsets
/// emptied, and the unaccounted one appends a byte inside cbCabinet.
#[test]
fn cab_unsigned_table_fixtures_derive_from_their_good_counterpart() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let read = |name: &str| std::fs::read(dir.join(name)).unwrap();
    let no_reserve = read("unsigned-cab-no-reserve.cab");
    for (name, base, at, value) in [
        (
            "folder-table",
            "unsigned-cab-no-reserve.cab",
            26,
            &[5u8, 0][..],
        ),
        ("file-table", "unsigned-cab-no-reserve.cab", 28, &[2, 0]),
        ("data-table", "unsigned-cab-no-reserve.cab", 40, &[2, 0]),
        ("data-block", "unsigned-cab-no-reserve.cab", 66, &[5, 0]),
        ("no-files", "unsigned-cab-no-reserve.cab", 28, &[0, 0]),
        ("file-offset", "unsigned-cab-no-reserve.cab", 16, &[45]),
        ("data-offset", "unsigned-cab-no-reserve.cab", 36, &[63]),
        ("split-block", "unsigned-cab-no-reserve.cab", 68, &[0, 0]),
        ("file-folder", "unsigned-cab-no-reserve.cab", 52, &[1, 0]),
        ("file-bounds", "unsigned-cab-no-reserve.cab", 44, &[5]),
        ("file-name", "unsigned-cab-no-reserve.cab", 60, &[0]),
        (
            "folder-reserve-overrun",
            "unsigned-cab-folder-reserve-128.cab",
            38,
            &[255],
        ),
        (
            "data-reserve-overrun",
            "unsigned-cab-data-reserve.cab",
            39,
            &[255],
        ),
    ] {
        let mut expected = read(base);
        assert_ne!(&expected[at..at + value.len()], value, "{name}");
        expected[at..at + value.len()].copy_from_slice(value);
        assert_eq!(
            read(&format!("bad-cab-unsigned-{name}.cab")),
            expected,
            "{name}"
        );
    }
    let mut empty = no_reserve[..36].to_vec();
    empty[8..12].copy_from_slice(&36u32.to_le_bytes());
    empty[16..20].copy_from_slice(&36u32.to_le_bytes());
    empty[26..30].fill(0);
    assert_eq!(read("bad-cab-unsigned-empty.cab"), empty);
    let mut unaccounted = no_reserve.clone();
    unaccounted.push(0);
    unaccounted[8..12].copy_from_slice(&75u32.to_le_bytes());
    assert_eq!(read("bad-cab-unsigned-unaccounted.cab"), unaccounted);
}

/// The good reserve fixtures carry the reserve sizes their cases name and no
/// per-cabinet reserve, and the data-reserve one is the no-reserve cabinet
/// with only the sizes and a four-byte per-datablock reserve inserted.
#[test]
fn cab_unsigned_reserve_fixtures_have_their_reserve_sizes() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let read = |name: &str| std::fs::read(dir.join(name)).unwrap();
    let folder = read("unsigned-cab-folder-reserve-128.cab");
    assert_eq!(&folder[30..32], &4u16.to_le_bytes(), "cfhdrRESERVE_PRESENT");
    assert_eq!(
        &folder[36..40],
        &[0, 0, 128, 0],
        "cbCFHeader, cbCFFolder, cbCFData"
    );
    assert_eq!(&folder[46..48], &1u16.to_le_bytes(), "typeCompress MSZIP");
    assert_eq!(&folder[48..176], &[0; 128][..], "per-folder reserve");
    assert_eq!(&folder[16..20], &176u32.to_le_bytes(), "coffFiles");
    assert_eq!(&folder[40..44], &194u32.to_le_bytes(), "coffCabStart");
    assert_eq!(&folder[202..204], b"CK", "MSZIP signature");
    assert_eq!(
        &folder[8..12],
        &(folder.len() as u32).to_le_bytes(),
        "cbCabinet"
    );
    let no_reserve = read("unsigned-cab-no-reserve.cab");
    let data = read("unsigned-cab-data-reserve.cab");
    assert_eq!(
        &data[36..40],
        &[0, 0, 0, 4],
        "cbCFHeader, cbCFFolder, cbCFData"
    );
    assert_eq!(&data[74..78], &[0; 4], "per-datablock reserve");
    let mut expected = no_reserve.clone();
    expected[8..12].copy_from_slice(&82u32.to_le_bytes());
    expected[16..20].copy_from_slice(&48u32.to_le_bytes());
    expected[30..32].copy_from_slice(&4u16.to_le_bytes());
    expected[36..40].copy_from_slice(&66u32.to_le_bytes());
    let mut stripped = data.clone();
    stripped.drain(74..78);
    stripped.drain(36..40);
    assert_eq!(stripped, expected);
}
