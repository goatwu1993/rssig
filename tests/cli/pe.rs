//! In-process CLI regressions against committed PE fixtures.
use super::support::*;
use rssig_engine::domain::{DigestAlgorithm, PolicyRevocation, PolicyTrust};
use serde_json::json;

fn expected_certificate_choice() -> serde_json::Value {
    let der: String = include_bytes!("../fixtures/attribute-certificate-v1.der")
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    json!([{"tag": 161, "der": der}])
}

#[test]
fn certificate_choice_in_publisher_is_unverified_metadata() {
    let output = run_fixture("good-pe-certificate-choice.exe", TRUSTED);
    expect_success(&output);
    let result = &output.json["results"][0];
    assert_eq!(result["signatures"][0]["path"].as_array().unwrap().len(), 2);
    assert_eq!(result["policy"]["revocation"], "crl");
    // The answer names certificates; the library's result holds the
    // certificate choices of other forms and the certificates carried.
    let verification = verify_library_as("good-pe-certificate-choice.exe", TRUSTED).unwrap();
    let verified = verification.verified().next().unwrap();
    let choices = verified.other_certificate_choices();
    assert_eq!(
        serde_json::to_value(choices).unwrap(),
        expected_certificate_choice()
    );
    assert_eq!(verified.certificates().len(), 2);
    assert_eq!(verified.path().unwrap().certificates().len(), 2);
    assert_eq!(choices.len(), 1);
    assert_eq!(choices[0].tag, 161);
    assert_eq!(choices[0].der, expected_certificate_choice()[0]["der"]);
}

#[test]
fn certificate_choice_in_timestamp_is_unverified_metadata() {
    let output = run_fixture("good-rfc3161-certificate-choice.exe", TRUSTED);
    expect_success(&output);
    assert_eq!(output.json["results"][0]["policy"]["revocation"], "crl");
    let verification = verify_library_as("good-rfc3161-certificate-choice.exe", TRUSTED).unwrap();
    let timestamp = verification.verified().next().unwrap().timestamp().unwrap();
    assert_eq!(
        serde_json::to_value(timestamp.other_certificate_choices()).unwrap(),
        expected_certificate_choice()
    );
    assert_eq!(
        timestamp.signer().subject().common_names,
        ["rssig test TSA"]
    );
    assert_eq!(
        timestamp.path().unwrap().revocation().status,
        rssig_engine::domain::RevocationStatus::Good
    );
    assert_eq!(timestamp.other_certificate_choices()[0].tag, 161);
}

#[test]
fn certificate_choice_malformed_der_is_rejected() {
    let output = run_fixture("bad-rfc3161-certificate-choice-der.exe", TRUSTED);
    expect_failure(
        &output,
        1,
        "invalid_timestamp",
        "Invalid timestamp",
        Some("timestamp"),
        Some("truncated DER value"),
    );
}

#[test]
fn certificate_choice_unknown_tag_is_rejected() {
    let output = run_fixture("bad-rfc3161-certificate-choice-tag.exe", TRUSTED);
    expect_failure(
        &output,
        1,
        "invalid_timestamp",
        "Invalid timestamp",
        Some("timestamp"),
        Some("unsupported CertificateChoices tag"),
    );
}

#[test]
fn certificate_choice_does_not_bypass_timestamp_signature() {
    let output = run_fixture("bad-rfc3161-certificate-choice-signature.exe", TRUSTED);
    expect_failure(
        &output,
        1,
        "invalid_timestamp",
        "Invalid timestamp",
        Some("timestamp"),
        Some("signature error"),
    );
}

#[test]
fn certificate_choice_cannot_replace_signer() {
    let output = run_fixture("bad-rfc3161-certificate-choice-no-signer.exe", TRUSTED);
    expect_failure(
        &output,
        1,
        "invalid_timestamp",
        "Invalid timestamp",
        Some("timestamp"),
        Some("signer certificate missing"),
    );
}

#[test]
fn fractional_timestamp_preserves_precision() {
    let output = run_fixture("good-rfc3161-fractional.exe", TRUSTED);
    expect_success(&output);
    let timestamp = &output.json["results"][0]["signatures"][0]["timestamp"];
    assert_eq!(timestamp["signing_time"], 1799999999u64);
    assert_eq!(timestamp["fractional_seconds"], "5");
    // The time the TSA's path was judged at is the library's to give.
    let verification = verify_library_as("good-rfc3161-fractional.exe", TRUSTED).unwrap();
    let verified = verification.verified().next().unwrap();
    assert_eq!(
        verified
            .timestamp()
            .unwrap()
            .path()
            .unwrap()
            .validation_time(),
        1799999999u64
    );
    assert_eq!(
        output.success().signatures[0]
            .timestamp
            .as_ref()
            .unwrap()
            .fractional_seconds
            .as_deref(),
        Some("5")
    );
}

#[test]
fn fractional_timestamp_cannot_round_down_a_future_time() {
    let output = run_fixture("bad-rfc3161-fractional-future.exe", TRUSTED);
    expect_failure(
        &output,
        1,
        "timestamp_in_future",
        "Timestamp is in the future",
        Some("timestamp"),
        Some("timestamp is in the future"),
    );
}

#[test]
fn fractional_timestamp_cannot_round_down_past_certificate_expiry() {
    let output = run_fixture(
        "bad-rfc3161-fractional-expired.exe",
        &[
            "verify",
            "--no-system-roots",
            "--roots",
            "fixtures/root.der",
            "--no-revocation",
            "--time",
            "1800010001",
        ],
    );
    expect_failure(
        &output,
        1,
        "certificate_expired",
        "Certificate expired",
        Some("certificate_chain"),
        Some("fractional timestamp exceeds certificate validity"),
    );
}

#[test]
fn fractional_timestamp_requires_canonical_encoding() {
    let output = run_fixture("bad-rfc3161-fractional-noncanonical.exe", TRUSTED);
    expect_failure(
        &output,
        1,
        "invalid_timestamp",
        "Invalid timestamp",
        Some("timestamp"),
        Some("noncanonical fractional GeneralizedTime"),
    );
}

#[test]
fn pe32() {
    let output = run_fixture("good-pe32.exe", TRUSTED_NO_REVOCATION);
    expect_success(&output);
    let report = output.success();
    let signature = &report.signatures[0];
    assert_eq!(report.signatures.len(), 1);
    assert_eq!(report.policy.trust, PolicyTrust::Roots);
    assert_eq!(report.policy.revocation, PolicyRevocation::None);
    assert_eq!(signature.digest_algorithm, Some(DigestAlgorithm::Sha256));
}

#[test]
fn pe64() {
    let output = run_fixture("good-pe64.exe", TRUSTED_NO_REVOCATION);
    expect_success(&output);
    let verification = verify_library_as("good-pe64.exe", TRUSTED_NO_REVOCATION).unwrap();
    let verified = verification.verified().next().unwrap();
    let report = output.success();
    let signature = &report.signatures[0];
    assert_eq!(report.signatures.len(), 1);
    assert_eq!(report.policy.trust, PolicyTrust::Roots);
    assert_eq!(report.policy.revocation, PolicyRevocation::None);
    assert_eq!(signature.digest_algorithm, Some(DigestAlgorithm::Sha256));
    assert_eq!(verified.signer().subject().common_names.len(), 1);
    assert_eq!(
        verified.signer().subject().common_names[0],
        "rssig test publisher"
    );
    assert_eq!(
        verified
            .signer()
            .extended_key_usage()
            .unwrap()
            .unwrap()
            .usages
            .len(),
        1
    );
    assert_eq!(
        verified
            .signer()
            .extended_key_usage()
            .unwrap()
            .unwrap()
            .usages[0]
            .oid,
        "1.3.6.1.5.5.7.3.3"
    );
    assert_eq!(
        verified
            .signer()
            .extended_key_usage()
            .unwrap()
            .unwrap()
            .usages[0]
            .name
            .map(|name| name.as_str()),
        Some("code_signing")
    );
    assert_eq!(verified.path().unwrap().certificates().len(), 2);
    assert_eq!(
        verified.path().unwrap().certificates()[0]
            .subject()
            .common_names
            .len(),
        1
    );
    assert_eq!(
        verified.path().unwrap().certificates()[0]
            .subject()
            .common_names[0],
        "rssig test publisher"
    );
    assert_eq!(
        verified.path().unwrap().certificates()[1]
            .subject()
            .common_names
            .len(),
        1
    );
    assert_eq!(
        verified.path().unwrap().certificates()[1]
            .subject()
            .common_names[0],
        "rssig test root"
    );
}

#[test]
fn page_hashes() {
    let output = run_fixture("good-page-hashes.exe", TRUSTED_NO_REVOCATION);
    expect_success(&output);
    let report = output.success();
    let signature = &report.signatures[0];
    assert_eq!(report.signatures.len(), 1);
    assert_eq!(report.policy.trust, PolicyTrust::Roots);
    assert_eq!(report.policy.revocation, PolicyRevocation::None);
    assert_eq!(signature.digest_algorithm, Some(DigestAlgorithm::Sha256));
}

#[test]
fn checksum_excluded() {
    let output = run_fixture("good-modified-checksum.exe", TRUSTED_NO_REVOCATION);
    expect_success(&output);
    let report = output.success();
    let signature = &report.signatures[0];
    assert_eq!(report.signatures.len(), 1);
    assert_eq!(report.policy.trust, PolicyTrust::Roots);
    assert_eq!(report.policy.revocation, PolicyRevocation::None);
    assert_eq!(signature.digest_algorithm, Some(DigestAlgorithm::Sha256));
}

#[test]
fn integrity_only() {
    let output = run_fixture("good-pe64.exe", INTEGRITY);
    expect_success(&output);
    let report = output.success();
    assert!(report.signatures[0].verified);
    assert_eq!(report.signatures.len(), 1);
    assert_eq!(report.policy.trust, PolicyTrust::None);
    assert_eq!(report.policy.revocation, PolicyRevocation::None);
}

#[test]
fn nested_signatures() {
    let output = run_fixture("good-nested.exe", TRUSTED_NO_REVOCATION);
    expect_success(&output);
    let report = output.success();
    assert_eq!(report.signatures.len(), 2);
    assert_eq!(report.signatures[0].nested_depth, 0);
    assert_eq!(report.signatures[1].nested_depth, 1);
}

#[test]
fn current_crl() {
    let output = run_fixture("good-pe64.exe", TRUSTED);
    expect_success(&output);
    let verification = verify_library_as("good-pe64.exe", TRUSTED).unwrap();
    let verified = verification.verified().next().unwrap();
    let report = output.success();
    assert!(report.signatures[0].verified);
    assert_eq!(report.signatures.len(), 1);
    assert_eq!(report.policy.trust, PolicyTrust::Roots);
    assert_eq!(report.policy.revocation, PolicyRevocation::Crl);
    assert!(matches!(
        verified.path().unwrap().revocation().status,
        rssig_engine::domain::RevocationStatus::Good
    ));
    assert_eq!(
        verified
            .path()
            .unwrap()
            .revocation()
            .method
            .map(|method| method.as_str()),
        Some("crl")
    );
    assert_eq!(verification.crls().len(), 1);
    assert_eq!(verification.crls()[0].issuer().common_names.len(), 1);
    assert_eq!(
        verification.crls()[0].issuer().common_names[0],
        "rssig test root"
    );
    assert_eq!(verification.crls()[0].this_update(), 1799999900);
    assert_eq!(verification.crls()[0].next_update(), Some(1800001000));
}

#[test]
fn tampered_image() {
    let output = run_fixture("bad-image-digest.exe", INTEGRITY);
    expect_failure(
        &output,
        1,
        "image_digest_mismatch",
        "PE image digest mismatch",
        Some("image_digest"),
        Some("PE image digest mismatch"),
    );
    assert_eq!(
        output.json["results"][0]["error"]["details"]["digest"]["algorithm"],
        json!("sha256")
    );
    assert_eq!(
        output.json["results"][0]["error"]["details"]["digest"]["computed"],
        json!("821ba3d28e9ea20b53901de76a090d109e9dced8426ca75f2f844543b59cd243")
    );
    assert_eq!(
        output.json["results"][0]["error"]["details"]["digest"]["expected"],
        json!("dea5b51087a941e1757bc435b116fc1a7dfc9c8343bf4cb27b7fc9431a9dd30f")
    );
}

#[test]
fn bad_cms() {
    let output = run_fixture("bad-cms-signature.exe", INTEGRITY);
    expect_failure(
        &output,
        1,
        "invalid_signature",
        "Invalid signature",
        None,
        Some("CMS signature verification"),
    );
}

/// The CMS stage reports its context and the signer check's error as two
/// causes, and the public `verify_pe` boundary keeps them rather than
/// reducing them to the message (CLI-T004).
#[test]
fn bad_cms_content_type_keeps_the_cms_stage_context_as_its_own_cause() {
    let output = run_fixture("bad-cms-content-type.exe", INTEGRITY);
    assert_eq!(output.exit_code, 1);
    let error = &output.json["results"][0]["error"];
    assert_eq!(error["code"], "invalid_signature");
    assert_eq!(error["stage"], "cms");
    assert_eq!(
        error["message"],
        "CMS signature verification: signed contentType mismatch"
    );
    assert_eq!(
        error["causes"],
        json!(["CMS signature verification", "signed contentType mismatch"])
    );
}

#[test]
fn bad_page_hashes() {
    let output = run_fixture("bad-page-hashes.exe", INTEGRITY);
    expect_failure(
        &output,
        1,
        "page_hash_mismatch",
        "Page hash mismatch",
        Some("page_hashes"),
        Some("page hash mismatch"),
    );
}

#[test]
fn bad_imprint() {
    let output = run_fixture("bad-timestamp-imprint.exe", INTEGRITY);
    expect_failure(
        &output,
        1,
        "timestamp_imprint_mismatch",
        "Timestamp imprint mismatch",
        None,
        Some("timestamp imprint mismatch"),
    );
}

#[test]
fn future_timestamp() {
    let output = run_fixture("bad-future-timestamp.exe", INTEGRITY);
    expect_failure(
        &output,
        1,
        "timestamp_in_future",
        "Timestamp is in the future",
        None,
        Some("timestamp is in the future"),
    );
}

#[test]
fn unsigned() {
    let output = run_fixture("unsigned.exe", INTEGRITY);
    expect_failure(
        &output,
        1,
        "unsigned",
        "Missing embedded signature",
        Some("pe"),
        Some("no embedded signature"),
    );
}

#[test]
fn truncated() {
    let output = run_fixture("bad-truncated.exe", INTEGRITY);
    expect_failure(
        &output,
        1,
        "invalid_pe",
        "Invalid PE image",
        Some("pe"),
        Some("truncated optional header"),
    );
}

#[test]
fn trailing_data() {
    let output = run_fixture("bad-trailing-data.exe", INTEGRITY);
    expect_failure(
        &output,
        1,
        "invalid_pe",
        "Invalid PE image",
        Some("pe"),
        Some("certificate table must end at EOF"),
    );
}

#[test]
fn wrong_tsa_eku() {
    let output = run_fixture("bad-timestamp-eku.exe", TRUSTED_NO_REVOCATION);
    expect_failure(
        &output,
        1,
        "invalid_eku",
        "Invalid extended key usage",
        None,
        Some("TSA EKU"),
    );
}

#[test]
fn rfc3161() {
    let output = run_fixture("good-rfc3161.exe", TRUSTED_NO_REVOCATION);
    expect_success(&output);
    let verification = verify_library_as("good-rfc3161.exe", TRUSTED_NO_REVOCATION).unwrap();
    let verified = verification.verified().next().unwrap();
    let report = output.success();
    let signature = &report.signatures[0];
    assert_eq!(report.signatures.len(), 1);
    assert_eq!(
        signature
            .timestamp
            .as_ref()
            .map(|timestamp| timestamp.signing_time),
        Some(1800000000)
    );
    assert_eq!(report.policy.trust, PolicyTrust::Roots);
    assert_eq!(
        signature.timestamp.as_ref().unwrap().kind.as_str(),
        "rfc3161"
    );
    assert_eq!(
        signature.timestamp.as_ref().unwrap().signing_time,
        1800000000
    );
    assert_eq!(
        verified
            .timestamp()
            .unwrap()
            .signer()
            .subject()
            .common_names
            .len(),
        1
    );
    assert_eq!(
        verified
            .timestamp()
            .unwrap()
            .signer()
            .subject()
            .common_names[0],
        "rssig test TSA"
    );
}

#[test]
fn legacy_counter() {
    let output = run_fixture("good-countersignature.exe", TRUSTED_NO_REVOCATION);
    expect_success(&output);
    let report = output.success();
    let signature = &report.signatures[0];
    assert_eq!(report.signatures.len(), 1);
    assert_eq!(
        signature
            .timestamp
            .as_ref()
            .map(|timestamp| timestamp.signing_time),
        Some(1800000000)
    );
    assert_eq!(report.policy.trust, PolicyTrust::Roots);
}

#[test]
fn expired_without_timestamp() {
    let output = run_fixture("good-pe64.exe", AFTER_CERTIFICATE_EXPIRY);
    expect_failure(
        &output,
        1,
        "certificate_expired",
        "Certificate expired",
        None,
        Some("a certificate in the path has expired"),
    );
}

#[test]
fn expired_with_rfc3161() {
    let output = run_fixture("good-rfc3161.exe", AFTER_CERTIFICATE_EXPIRY);
    expect_success(&output);
    let report = output.success();
    let signature = &report.signatures[0];
    assert_eq!(report.signatures.len(), 1);
    assert_eq!(
        signature
            .timestamp
            .as_ref()
            .map(|timestamp| timestamp.signing_time),
        Some(1800000000)
    );
    assert_eq!(report.policy.trust, PolicyTrust::Roots);
}

#[test]
fn expired_with_counter() {
    let output = run_fixture("good-countersignature.exe", AFTER_CERTIFICATE_EXPIRY);
    expect_success(&output);
    let report = output.success();
    let signature = &report.signatures[0];
    assert_eq!(report.signatures.len(), 1);
    assert_eq!(
        signature
            .timestamp
            .as_ref()
            .map(|timestamp| timestamp.signing_time),
        Some(1800000000)
    );
    assert_eq!(report.policy.trust, PolicyTrust::Roots);
}

#[test]
fn revoked() {
    let output = run_fixture("good-pe64.exe", REVOKED);
    expect_failure(
        &output,
        1,
        "certificate_revoked",
        "Certificate revoked",
        None,
        Some("a certificate in the path is revoked"),
    );
}

#[test]
fn expired_crl() {
    let output = run_fixture("good-pe64.exe", EXPIRED_CRL);
    expect_failure(
        &output,
        1,
        "crl_expired",
        "CRL expired",
        None,
        Some("CRL has expired"),
    );
}

#[test]
fn forged_crl() {
    let output = run_fixture("good-pe64.exe", FORGED_CRL);
    expect_failure(
        &output,
        1,
        "invalid_crl_signature",
        "Invalid CRL signature",
        None,
        Some("a CRL's signature does not verify under its issuer's public key"),
    );
}

#[test]
fn unknown_root() {
    let output = run_fixture("good-pe64.exe", UNRELATED_ROOT);
    expect_failure(
        &output,
        1,
        "untrusted_root",
        "Untrusted root certificate",
        None,
        Some("no issuer chains the signer certificate to a configured trust anchor"),
    );
}

#[test]
fn missing_crl_policy() {
    expect_command_error("good-pe64.exe", MISSING_CRL_POLICY, "supply --crl");
}

#[test]
fn missing_input() {
    let output = run_fixture("missing.exe", INTEGRITY);
    expect_failure(
        &output,
        1,
        "read_failed",
        "Input read failed",
        None,
        Some("reading"),
    );
    // Built directly, never converted: no causes (docs/cli.md, CLI-007).
    assert_eq!(output.json["results"][0]["error"]["causes"], json!([]));
}

#[test]
fn missing_input_reports_its_io_kind_as_a_documented_name() {
    // docs/problems.md, `read_failed`: `io_kind` is a snake-case name, never
    // Rust `Debug` text such as `NotFound` (LIB-T020).
    let output = run_fixture("missing.exe", INTEGRITY);
    let details = &output.json["results"][0]["error"]["details"];
    assert_eq!(details["io_kind"], json!("not_found"));
}

#[test]
fn directory_input_reports_invalid_input_as_its_io_kind() {
    // A directory opens for reading and is then refused as not a regular
    // file (docs/problems.md, `read_failed`). Fixtures are one flat
    // directory of files (tests/manifest.rs), so no case names a directory.
    let output = run_fixture("", INTEGRITY);
    let error = &output.json["results"][0]["error"];
    assert_eq!(error["code"], json!("read_failed"));
    assert_eq!(error["details"]["io_kind"], json!("invalid_input"));
}

#[test]
fn intermediate_without_eku() {
    let output = run_fixture("good-intermediate.exe", TRUSTED_NO_REVOCATION);
    expect_success(&output);
}

#[test]
fn ca_key_usage() {
    let output = run_fixture("bad-ca-key-usage.exe", TRUSTED_NO_REVOCATION);
    expect_failure(
        &output,
        1,
        "invalid_key_usage",
        "Invalid key usage",
        None,
        None,
    );
}

#[test]
fn unsupported_signature() {
    let output = run_fixture("unsupported-signature-algorithm.exe", INTEGRITY);
    expect_failure(
        &output,
        1,
        "unsupported_algorithm",
        "Unsupported algorithm",
        Some("cms"),
        None,
    );
    assert_eq!(
        output.json["results"][0]["error"]["details"]["oid"],
        json!("1.2.840.10045.4.3.127")
    );
}

#[test]
fn unsupported_digest() {
    let output = run_fixture("unsupported-digest-algorithm.exe", INTEGRITY);
    expect_failure(
        &output,
        1,
        "unsupported_algorithm",
        "Unsupported algorithm",
        Some("cms"),
        None,
    );
    assert_eq!(
        output.json["results"][0]["error"]["details"]["oid"],
        json!("2.16.840.1.101.3.4.2.127")
    );
}

#[test]
fn certificate_payload() {
    let output = run_fixture("bad-certificate-payload.exe", INTEGRITY);
    expect_failure(
        &output,
        1,
        "invalid_certificate_table",
        "Invalid certificate table",
        Some("certificate_table"),
        None,
    );
}

/// PE-008: a certificate table holds one WIN_CERTIFICATE. A second entry
/// repeats the first's revision 2.0 PKCS#7 pair, so it is
/// `duplicate_certificate_entry` at `certificate_table` with its index, a
/// fatal table error under `--signatures all` and `any` alike: no
/// signature is checked and no outcome is listed. It is found as soon as
/// the table walk frames the second entry, so a table of 65 stops there and
/// a payload defect (a nonzero byte after either entry's DER object) is
/// never read; a second entry whose walk framing fails is PE-004's
/// `invalid_certificate_table` first.
#[test]
fn a_second_certificate_table_entry_is_a_duplicate() {
    for policy in ["all", "any"] {
        let arguments = [TRUSTED, &["--signatures", policy]].concat();
        for file in [
            "pe-008-two-good-entries.exe",
            "pe-008-efi-two-good-entries.exe",
            "pe-008-65-entries.exe",
            "pe-008-trailing-then-good-entries.exe",
            "pe-008-good-then-trailing-entries.exe",
        ] {
            let output = run_fixture(file, &arguments);
            expect_failure(
                &output,
                1,
                "duplicate_certificate_entry",
                "Duplicate certificate table entry",
                Some("certificate_table"),
                None,
            );
            let error = &output.json["results"][0]["error"];
            assert_eq!(error["details"], json!({"entry": 1}), "{file} {policy}");
            let listed = output.json["results"][0].get("signatures");
            assert!(listed.is_none(), "{file} {policy}");
        }
        let output = run_fixture("pe-008-good-then-overlong-entries.exe", &arguments);
        expect_failure(
            &output,
            1,
            "invalid_certificate_table",
            "Invalid certificate table",
            Some("certificate_table"),
            None,
        );
    }
}

#[test]
fn a_time_that_is_no_number_is_a_usage_error() {
    expect_command_error("good-pe64.exe", INVALID_TIME, "invalid");
}

#[test]
fn bad_cms_content_digest() {
    let output = run_fixture("bad-cms-content-digest.exe", INTEGRITY);
    expect_failure(
        &output,
        1,
        "content_digest_mismatch",
        "Content digest mismatch",
        Some("cms"),
        Some("CMS content digest mismatch"),
    );
}

#[test]
fn bad_cms_content_type() {
    let output = run_fixture("bad-cms-content-type.exe", INTEGRITY);
    expect_failure(
        &output,
        1,
        "invalid_signature",
        "Invalid signature",
        Some("cms"),
        Some("signed contentType mismatch"),
    );
}

#[test]
fn bad_signer_issuer() {
    let output = run_fixture("bad-signer-issuer.exe", INTEGRITY);
    expect_failure(
        &output,
        1,
        "invalid_signature",
        "Invalid signature",
        Some("cms"),
        Some("signer certificate missing"),
    );
}

#[test]
fn bad_signer_serial() {
    let output = run_fixture("bad-signer-serial.exe", INTEGRITY);
    expect_failure(
        &output,
        1,
        "invalid_signature",
        "Invalid signature",
        Some("cms"),
        Some("signer certificate missing"),
    );
}

#[test]
fn bad_cms_digest_set() {
    let output = run_fixture("bad-cms-digest-set.exe", INTEGRITY);
    expect_failure(
        &output,
        1,
        "invalid_signature",
        "Invalid signature",
        Some("cms"),
        Some("signer digest absent from SignedData digestAlgorithms"),
    );
}

#[test]
fn bad_signature_digest_algorithm() {
    let output = run_fixture("bad-signature-digest-algorithm.exe", INTEGRITY);
    expect_failure(
        &output,
        1,
        "unsupported_algorithm",
        "Unsupported algorithm",
        Some("cms"),
        Some("unsupported signature algorithm"),
    );
}

#[test]
fn an_undecodable_digest_algorithm_oid_is_reported_by_its_bytes_alone() {
    // ALG-T006: the OID does not decode, so `details` carries `oid_value_hex`
    // and no `oid` member (never `"oid": null`).
    let output = run_fixture("bad-signer-digest-algorithm-oid.exe", INTEGRITY);
    expect_failure(
        &output,
        1,
        "unsupported_algorithm",
        "Unsupported algorithm",
        Some("cms"),
        Some("unsupported"),
    );
    let details = output.json["results"][0]["error"]["details"]
        .as_object()
        .unwrap();
    assert_eq!(details["oid_value_hex"], "608648016503040281");
    assert!(
        !details.contains_key("oid"),
        "details must leave out an undecoded oid: {details:?}"
    );
}

#[test]
fn a_non_minimal_digest_algorithm_oid_arc_has_no_dotted_form() {
    // ALG-T007: `2a 80 01` is not minimal; const-oid read it as "1.2.1".
    let output = run_fixture("bad-signer-digest-algorithm-oid-non-minimal.exe", INTEGRITY);
    expect_failure(
        &output,
        1,
        "unsupported_algorithm",
        "Unsupported algorithm",
        Some("cms"),
        Some("unsupported"),
    );
    let details = output.json["results"][0]["error"]["details"]
        .as_object()
        .unwrap();
    assert_eq!(details["oid_value_hex"], "2a8001");
    assert!(!details.contains_key("oid"), "{details:?}");
}

#[test]
fn a_digest_algorithm_oid_arc_past_u32_is_reported_as_written() {
    // ALG-T007: const-oid read `2a ff ff ff ff 0f` as "1.2.4294967183".
    let output = run_fixture("bad-signer-digest-algorithm-oid-wide-arc.exe", INTEGRITY);
    expect_failure(
        &output,
        1,
        "unsupported_algorithm",
        "Unsupported algorithm",
        Some("cms"),
        Some("unsupported"),
    );
    let details = &output.json["results"][0]["error"]["details"];
    assert_eq!(details["oid"], "1.2.34359738255");
    assert_eq!(details["oid_value_hex"], "2affffffff0f");
}

#[test]
fn a_two_octet_digest_algorithm_oid_is_reported_as_written() {
    // ALG-T007: const-oid refuses `2a 03`, which is 1.2.3.
    let output = run_fixture("bad-signer-digest-algorithm-oid-short.exe", INTEGRITY);
    expect_failure(
        &output,
        1,
        "unsupported_algorithm",
        "Unsupported algorithm",
        Some("cms"),
        Some("unsupported"),
    );
    let details = &output.json["results"][0]["error"]["details"];
    assert_eq!(details["oid"], "1.2.3");
    assert_eq!(details["oid_value_hex"], "2a03");
}

#[test]
fn bad_signature_key_algorithm() {
    let output = run_fixture("bad-signature-key-algorithm.exe", INTEGRITY);
    expect_failure(
        &output,
        1,
        "invalid_signature",
        "Invalid signature",
        Some("cms"),
        Some("unknown/unsupported algorithm OID: 1.2.840.113549.1.1.1"),
    );
}

#[test]
fn bad_signer_public_key() {
    let output = run_fixture("bad-signer-public-key.exe", INTEGRITY);
    expect_failure(
        &output,
        1,
        "invalid_signature",
        "Invalid signature",
        Some("cms"),
        Some("signature error"),
    );
}

#[test]
fn bad_countersignature_digest() {
    let output = run_fixture("bad-countersignature-digest.exe", INTEGRITY);
    expect_failure(
        &output,
        1,
        "content_digest_mismatch",
        "Content digest mismatch",
        Some("cms"),
        Some("CMS content digest mismatch"),
    );
}

#[test]
fn bad_timestamp_signature() {
    let output = run_fixture("bad-timestamp-signature.exe", INTEGRITY);
    expect_failure(
        &output,
        1,
        "invalid_timestamp",
        "Invalid timestamp",
        Some("timestamp"),
        Some("signature error"),
    );
}

#[test]
fn bad_countersignature_signature() {
    let output = run_fixture("bad-countersignature-signature.exe", INTEGRITY);
    expect_failure(
        &output,
        1,
        "invalid_timestamp",
        "Invalid timestamp",
        Some("timestamp"),
        Some("signature error"),
    );
}

#[test]
fn bad_nested_signature() {
    let output = run_fixture("bad-nested-signature.exe", INTEGRITY);
    expect_failure(
        &output,
        1,
        "invalid_signature",
        "Invalid signature",
        Some("cms"),
        Some("signature error"),
    );
}

#[test]
fn bad_certificate_not_yet_valid() {
    let output = run_fixture("bad-certificate-not-yet-valid.exe", TRUSTED);
    expect_failure(
        &output,
        1,
        "certificate_not_yet_valid",
        "Certificate not yet valid",
        Some("certificate_chain"),
        Some("a certificate in the path is not yet valid"),
    );
}

#[test]
fn bad_certificate_expired() {
    let output = run_fixture("bad-certificate-expired.exe", TRUSTED);
    expect_failure(
        &output,
        1,
        "certificate_expired",
        "Certificate expired",
        Some("certificate_chain"),
        Some("a certificate in the path has expired"),
    );
}

#[test]
fn bad_signer_eku() {
    let output = run_fixture("bad-signer-eku.exe", TRUSTED);
    expect_failure(
        &output,
        1,
        "invalid_eku",
        "Invalid extended key usage",
        Some("certificate"),
        Some("signer certificate lacks required EKU"),
    );
}

#[test]
fn bad_signer_key_usage() {
    let output = run_fixture("bad-signer-key-usage.exe", TRUSTED);
    expect_failure(
        &output,
        1,
        "invalid_key_usage",
        "Invalid key usage",
        Some("certificate"),
        Some("signer KeyUsage lacks digitalSignature"),
    );
}

#[test]
fn bad_certificate_signature() {
    let output = run_fixture("bad-certificate-signature.exe", TRUSTED);
    expect_failure(
        &output,
        1,
        "certificate_chain_invalid",
        "Invalid certificate chain",
        Some("certificate_chain"),
        Some("does not verify under its issuer's public key"),
    );
}

#[test]
fn bad_intermediate_signature() {
    let output = run_fixture("bad-intermediate-signature.exe", INTERMEDIATE_CRLS);
    expect_failure(
        &output,
        1,
        "certificate_chain_invalid",
        "Invalid certificate chain",
        Some("certificate_chain"),
        Some("does not verify under its issuer's public key"),
    );
}

#[test]
fn bad_crl_not_yet_valid() {
    let output = run_fixture("good-pe64.exe", FUTURE_CRL);
    expect_failure(
        &output,
        1,
        "crl_not_yet_valid",
        "CRL not yet valid",
        Some("revocation"),
        Some("CRL thisUpdate is in the future"),
    );
}

#[test]
fn intermediate_current_crls() {
    let output = run_fixture("good-intermediate.exe", INTERMEDIATE_CRLS);
    expect_success(&output);
    let report = output.success();
    assert!(report.signatures[0].verified);
    assert_eq!(report.signatures.len(), 1);
    assert_eq!(report.policy.trust, PolicyTrust::Roots);
    assert_eq!(report.policy.revocation, PolicyRevocation::Crl);
}

#[test]
fn pe_gap_overlay_preserves_image_digest_policy() {
    let output = run_fixture("bad-pe-gap-overlay-digest.exe", TRUSTED);
    assert_eq!(output.exit_code, 1);
    let error = &output.json["results"][0]["error"];
    assert_eq!(error["code"], "image_digest_mismatch");
    assert_eq!(error["stage"], "image_digest");
    assert_eq!(
        error["details"]["digest"]["computed"],
        "52dcc6b7526e7ebf531f9493ebba135f41eba0639a9cad7c7518fb6e2f5fc21d"
    );
}

#[test]
fn pe_certificate_range_must_end_at_eof() {
    let output = run_fixture("bad-pe-certificate-range.exe", TRUSTED);
    assert_eq!(output.exit_code, 1);
    assert_eq!(output.json["results"][0]["error"]["code"], "invalid_pe");
    assert_eq!(output.json["results"][0]["error"]["stage"], "pe");
}

/// ALG-006: an RSA key whose modulus is 2052 bits, not a multiple of 8,
/// signs the file (the signer's key, read by `verify_spki`) and, as the
/// root's key, the signer's certificate (`RustCryptoAlgorithm`) and the CRL
/// (`verify_spki`, through `signed_by`).
const RSA_2052_TRUSTED: &[&str] = &[
    "verify",
    "--no-system-roots",
    "--roots",
    "fixtures/alg-rsa-2052-root.der",
    "--crl",
    "fixtures/alg-rsa-2052-root.crl",
    "--time",
    "1800000000",
];

#[test]
fn rsa_2052_signer_verifies() {
    let output = run_fixture("alg-rsa-2052.exe", INTEGRITY);
    expect_success(&output);
    let verification = verify_library_as("alg-rsa-2052.exe", INTEGRITY).unwrap();
    assert_eq!(
        first_verified(&verification)
            .signer()
            .subject()
            .common_names,
        ["rssig RSA-2052 test signer"]
    );
    assert_eq!(output.json["results"][0]["policy"]["trust"], "none");
}

#[test]
fn rsa_2052_root_and_signer_verify() {
    let output = run_fixture("alg-rsa-2052.exe", RSA_2052_TRUSTED);
    expect_success(&output);
    let policy = &output.json["results"][0]["policy"];
    assert_eq!(policy["trust"], "roots");
    assert_eq!(policy["revocation"], "crl");
    let verification = verify_library_as("alg-rsa-2052.exe", RSA_2052_TRUSTED).unwrap();
    let path = first_verified(&verification).path().unwrap();
    assert_eq!(
        path.revocation().status,
        rssig_engine::domain::RevocationStatus::Good
    );
    assert_eq!(
        path.certificates()[1].subject().common_names,
        ["rssig RSA-2052 test root"]
    );
}

/// ALG-007: the RSA-2052 signer's signature is 257 octets, the modulus's
/// length, and starts with a zero octet; written so, it verifies under the
/// trusted chain of ALG-006.
#[test]
fn rsa_signature_of_modulus_length_with_a_leading_zero_verifies() {
    let input = "alg-rsa-2052-signature-leading-zero.exe";
    let output = run_fixture(input, RSA_2052_TRUSTED);
    expect_success(&output);
    assert_eq!(output.json["results"][0]["policy"]["trust"], "roots");
    assert_eq!(output.json["results"][0]["signatures"][0]["verified"], true);
    let verification = verify_library_as(input, RSA_2052_TRUSTED).unwrap();
    assert_eq!(
        first_verified(&verification)
            .path()
            .unwrap()
            .revocation()
            .status,
        rssig_engine::domain::RevocationStatus::Good
    );
}

/// ALG-007: the same signature without its leading zero octet, 256 octets,
/// is the same integer, and fails for its length.
#[test]
fn rsa_signature_shorter_than_the_modulus_fails() {
    let output = run_fixture("alg-rsa-2052-signature-short.exe", RSA_2052_TRUSTED);
    expect_failure(
        &output,
        1,
        "invalid_signature",
        "Invalid signature",
        Some("cms"),
        Some("signature error"),
    );
}

/// ALG-007: the same signature with another zero octet before it, 258
/// octets, is the same integer, and fails for its length.
#[test]
fn rsa_signature_longer_than_the_modulus_fails() {
    let output = run_fixture("alg-rsa-2052-signature-long.exe", RSA_2052_TRUSTED);
    expect_failure(
        &output,
        1,
        "invalid_signature",
        "Invalid signature",
        Some("cms"),
        Some("signature error"),
    );
}

/// ALG-008: the leading-zero signature plus the modulus, written in the
/// modulus's 257 octets, has the signature's residue but is not below the
/// modulus, and fails for that alone.
#[test]
fn rsa_signature_not_below_the_modulus_fails() {
    let output = run_fixture("alg-rsa-2052-signature-plus-modulus.exe", RSA_2052_TRUSTED);
    expect_failure(
        &output,
        1,
        "invalid_signature",
        "Invalid signature",
        Some("cms"),
        Some("signature error"),
    );
}
