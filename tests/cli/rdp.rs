use super::support::*;

fn expect_rdp_success(output: &Output) {
    expect_success(output);
    assert_eq!(output.success().format.as_str(), "rdp_signed_settings");
    let rdp = &output.json["results"][0]["rdp"];
    assert_eq!(rdp["full_file_signed"], false);
    assert!(!rdp["signed_settings"].as_array().unwrap().is_empty());
    assert_eq!(rdp["canonical_sha256"].as_str().unwrap().len(), 64);
    // An RDP signature signs no digest of the file: `digests`, which holds
    // the image, package, script and extended digests, is absent.
    for signature in output.json["results"][0]["signatures"].as_array().unwrap() {
        assert!(signature.get("digests").is_none());
    }
}

/// The extKeyUsage of the first signature's TSA certificate, as the library
/// gives it for the fixture under the command's `arguments`: the command's
/// JSON names the certificate and prints no extension.
fn tsa_eku(input: &str, arguments: &[&str]) -> rssig_engine::domain::EkuReport {
    let verification = verify_library_as(input, arguments).unwrap();
    let signature = verification.signatures()[0].result().unwrap();
    let tsa = signature.timestamp().unwrap().signer();
    tsa.extended_key_usage().unwrap().unwrap()
}

#[test]
fn rdp_trusted() {
    let output = run_fixture(
        "good.rdp",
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
    expect_rdp_success(&output);
}

#[test]
fn rdp_attributes() {
    let output = run_fixture(
        "good-rdp-attributes.rdp",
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
    expect_rdp_success(&output);
}

#[test]
fn rdp_utf8_bom() {
    let output = run_fixture(
        "good-rdp-utf8-bom.rdp",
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
    expect_rdp_success(&output);
}

#[test]
fn rdp_utf16le() {
    let output = run_fixture(
        "good-rdp-utf16le.rdp",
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
    expect_rdp_success(&output);
}

#[test]
fn rdp_utf16be() {
    let output = run_fixture(
        "good-rdp-utf16be.rdp",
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
    expect_rdp_success(&output);
}

#[test]
fn rdp_lf() {
    let output = run_fixture(
        "good-rdp-lf.rdp",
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
    expect_rdp_success(&output);
}

#[test]
fn rdp_no_final_newline() {
    let output = run_fixture(
        "good-rdp-no-final-newline.rdp",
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
    expect_rdp_success(&output);
}

#[test]
fn rdp_rsa() {
    let output = run_fixture(
        "good-rdp-rsa.rdp",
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
    expect_rdp_success(&output);
}

#[test]
fn rdp_server_auth() {
    let output = run_fixture(
        "good-rdp-server-auth.rdp",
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
    expect_rdp_success(&output);
}

#[test]
fn rdp_signing_usage() {
    let output = run_fixture(
        "good-rdp-signing-usage.rdp",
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
    expect_rdp_success(&output);
}

#[test]
fn rdp_unicode_unsigned() {
    let output = run_fixture(
        "good-rdp-unicode-unsigned.rdp",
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
    expect_rdp_success(&output);
}

#[test]
fn rdp_misnamed() {
    let output = run_fixture(
        "rdp-misnamed.bin",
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
    expect_rdp_success(&output);
}

#[test]
fn rdp_integrity() {
    let output = run_fixture(
        "good.rdp",
        &["verify", "--integrity-only", "--time", "1800000000"],
    );
    expect_rdp_success(&output);
}

#[test]
fn rdp_no_revocation() {
    let output = run_fixture(
        "good.rdp",
        &[
            "verify",
            "--no-system-roots",
            "--roots",
            "fixtures/root.der",
            "--no-revocation",
            "--time",
            "1800000000",
        ],
    );
    expect_rdp_success(&output);
}

#[test]
fn rdp_unsigned_change() {
    let output = run_fixture(
        "good-rdp-unsigned-change.rdp",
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
    expect_rdp_success(&output);
}

#[test]
fn rdp_rfc3161() {
    let output = run_fixture(
        "good-rdp-rfc3161.rdp",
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
    expect_rdp_success(&output);
}

#[test]
fn rdp_expired_with_rfc3161() {
    let output = run_fixture(
        "good-rdp-rfc3161.rdp",
        &[
            "verify",
            "--no-system-roots",
            "--roots",
            "fixtures/root.der",
            "--no-revocation",
            "--time",
            "1800020000",
        ],
    );
    expect_rdp_success(&output);
}

#[test]
fn rdp_countersignature() {
    let output = run_fixture(
        "good-rdp-countersignature.rdp",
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
    expect_rdp_success(&output);
}

#[test]
fn rdp_expired_with_countersignature() {
    let output = run_fixture(
        "good-rdp-countersignature.rdp",
        &[
            "verify",
            "--no-system-roots",
            "--roots",
            "fixtures/root.der",
            "--no-revocation",
            "--time",
            "1800020000",
        ],
    );
    expect_rdp_success(&output);
}

#[test]
fn rdp_sha384() {
    let output = run_fixture(
        "good-rdp-sha384.rdp",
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
    expect_rdp_success(&output);
}

#[test]
fn rdp_sha512() {
    let output = run_fixture(
        "good-rdp-sha512.rdp",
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
    expect_rdp_success(&output);
}

#[test]
fn rdp_sha1_denied() {
    let output = run_fixture(
        "legacy-rdp-sha1.rdp",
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
        Some("cms"),
        None,
    );
}

#[test]
fn rdp_sha1_allowed() {
    let output = run_fixture(
        "legacy-rdp-sha1.rdp",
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
    expect_rdp_success(&output);
}

#[test]
fn rdp_setting() {
    let output = run_fixture(
        "bad-rdp-setting.rdp",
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
fn rdp_scope_order() {
    let output = run_fixture(
        "bad-rdp-scope-order.rdp",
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
fn rdp_cms_signature() {
    let output = run_fixture(
        "bad-rdp-cms-signature.rdp",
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
fn rdp_attributes_setting() {
    let output = run_fixture(
        "bad-rdp-attributes-setting.rdp",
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
        "content_digest_mismatch",
        "Content digest mismatch",
        Some("cms"),
        None,
    );
}

#[test]
fn rdp_timestamp_imprint() {
    let output = run_fixture(
        "bad-rdp-timestamp-imprint.rdp",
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
fn rdp_duplicate() {
    let output = run_fixture(
        "bad-rdp-duplicate.rdp",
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
        "invalid_rdp",
        "Invalid RDP file",
        Some("rdp"),
        None,
    );
}

#[test]
fn rdp_case_duplicate() {
    let output = run_fixture(
        "bad-rdp-case-duplicate.rdp",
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
        "invalid_rdp",
        "Invalid RDP file",
        Some("rdp"),
        None,
    );
}

#[test]
fn rdp_duplicate_signature() {
    let output = run_fixture(
        "bad-rdp-duplicate-signature.rdp",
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
        "invalid_rdp",
        "Invalid RDP file",
        Some("rdp"),
        None,
    );
}

#[test]
fn rdp_duplicate_scope() {
    let output = run_fixture(
        "bad-rdp-duplicate-scope.rdp",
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
        "invalid_rdp",
        "Invalid RDP file",
        Some("rdp"),
        None,
    );
}

#[test]
fn rdp_missing_setting() {
    let output = run_fixture(
        "bad-rdp-missing-setting.rdp",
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
        "invalid_rdp",
        "Invalid RDP file",
        Some("rdp"),
        None,
    );
}

#[test]
fn rdp_wrong_type() {
    let output = run_fixture(
        "bad-rdp-wrong-type.rdp",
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
        "invalid_rdp",
        "Invalid RDP file",
        Some("rdp"),
        None,
    );
}

#[test]
fn rdp_invalid_integer() {
    let output = run_fixture(
        "bad-rdp-invalid-integer.rdp",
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
        "invalid_rdp",
        "Invalid RDP file",
        Some("rdp"),
        None,
    );
}

/// The RDP stage's context and the integer parser's error stay two causes
/// through `at` and the public `verify_rdp` boundary (CLI-T004). The second
/// is the standard library's wording, so no spec case pins it.
#[test]
fn rdp_invalid_integer_keeps_the_context_and_its_source_as_causes() {
    let output = run_fixture("bad-rdp-invalid-integer.rdp", TRUSTED);
    assert_eq!(output.exit_code, 1);
    let error = &output.json["results"][0]["error"];
    assert_eq!(error["code"], "invalid_rdp");
    assert_eq!(error["stage"], "rdp");
    // Pin the shape, not the second cause's text.
    let causes = error["causes"].as_array().unwrap();
    assert_eq!(causes.len(), 2);
    assert_eq!(causes[0], "invalid RDP integer");
    let joined = format!(
        "{}: {}",
        causes[0].as_str().unwrap(),
        causes[1].as_str().unwrap()
    );
    assert_eq!(error["message"], joined);
}

#[test]
fn rdp_missing_scope() {
    let output = run_fixture(
        "bad-rdp-missing-scope.rdp",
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
        "invalid_rdp",
        "Invalid RDP file",
        Some("rdp"),
        None,
    );
}

#[test]
fn rdp_empty_scope() {
    let output = run_fixture(
        "bad-rdp-empty-scope.rdp",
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
        "invalid_rdp",
        "Invalid RDP file",
        Some("rdp"),
        None,
    );
}

#[test]
fn rdp_scope_no_host() {
    let output = run_fixture(
        "bad-rdp-scope-no-host.rdp",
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
        "invalid_rdp",
        "Invalid RDP file",
        Some("rdp"),
        None,
    );
}

#[test]
fn rdp_blank_line() {
    let output = run_fixture(
        "bad-rdp-blank-line.rdp",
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
        "invalid_rdp",
        "Invalid RDP file",
        Some("rdp"),
        None,
    );
}

#[test]
fn rdp_lone_cr() {
    let output = run_fixture(
        "bad-rdp-lone-cr.rdp",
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
        "invalid_rdp",
        "Invalid RDP file",
        Some("rdp"),
        None,
    );
}

#[test]
fn rdp_empty_host() {
    let output = run_fixture(
        "bad-rdp-empty-host.rdp",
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
        "invalid_rdp",
        "Invalid RDP file",
        Some("rdp"),
        None,
    );
}

#[test]
fn rdp_invalid_line() {
    let output = run_fixture(
        "bad-rdp-invalid-line.rdp",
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
        "invalid_rdp",
        "Invalid RDP file",
        Some("rdp"),
        None,
    );
}

#[test]
fn rdp_base64() {
    let output = run_fixture(
        "bad-rdp-base64.rdp",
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
        "invalid_rdp",
        "Invalid RDP file",
        Some("rdp"),
        None,
    );
}

#[test]
fn rdp_header() {
    let output = run_fixture(
        "bad-rdp-header.rdp",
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
        "invalid_rdp",
        "Invalid RDP file",
        Some("rdp"),
        None,
    );
}

#[test]
fn rdp_version() {
    let output = run_fixture(
        "bad-rdp-version.rdp",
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
        "invalid_rdp",
        "Invalid RDP file",
        Some("rdp"),
        None,
    );
}

#[test]
fn rdp_length() {
    let output = run_fixture(
        "bad-rdp-length.rdp",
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
        "invalid_rdp",
        "Invalid RDP file",
        Some("rdp"),
        None,
    );
}

#[test]
fn rdp_short_header() {
    let output = run_fixture(
        "bad-rdp-short-header.rdp",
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
        "invalid_rdp",
        "Invalid RDP file",
        Some("rdp"),
        None,
    );
}

#[test]
fn rdp_utf8() {
    let output = run_fixture(
        "bad-rdp-utf8.rdp",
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
        "invalid_rdp",
        "Invalid RDP file",
        Some("rdp"),
        None,
    );
}

#[test]
fn rdp_odd_utf16() {
    let output = run_fixture(
        "bad-rdp-odd-utf16.rdp",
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
        "invalid_rdp",
        "Invalid RDP file",
        Some("rdp"),
        None,
    );
}

#[test]
fn rdp_aad_and_webauthn_scopes() {
    let output = run_fixture("good-rdp-newer-scopes.rdp", TRUSTED);
    expect_rdp_success(&output);
    let rdp = &output.json["results"][0]["rdp"];
    let scope = rdp["signscope"].as_array().unwrap();
    assert_eq!(scope[3..], ["EnableRdsAadAuth", "RedirectWebAuthn"]);
    let signed = rdp["signed_settings"].as_array().unwrap();
    for (setting, name) in signed[3..]
        .iter()
        .zip(["enablerdsaadauth", "redirectwebauthn"])
    {
        assert_eq!(setting["name"], name);
        assert_eq!(setting["value_type"], "i");
        assert_eq!(setting["value"], "1");
    }
    assert_eq!(signed.len(), 5);
}

#[test]
fn rdp_aad_scope_changed() {
    let output = run_fixture("bad-rdp-newer-scopes-aad-changed.rdp", TRUSTED);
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
fn rdp_webauthn_scope_changed() {
    let output = run_fixture("bad-rdp-newer-scopes-webauthn-changed.rdp", TRUSTED);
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
fn rdp_webauthn_scope_of_another_type() {
    let output = run_fixture("bad-rdp-newer-scopes-webauthn-string.rdp", TRUSTED);
    expect_failure(
        &output,
        1,
        "invalid_rdp",
        "Invalid RDP file",
        Some("rdp"),
        None,
    );
}

#[test]
fn rdp_unknown_scope() {
    let output = run_fixture(
        "bad-rdp-unknown-scope.rdp",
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
        "unsupported_rdp_scope",
        "Unsupported RDP signature scope",
        Some("rdp"),
        None,
    );
}

#[test]
fn rdp_cms_trailing() {
    let output = run_fixture(
        "bad-rdp-cms-trailing.rdp",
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
fn rdp_malformed_cms() {
    let output = run_fixture(
        "bad-rdp-malformed-cms.rdp",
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
fn rdp_attached_cms() {
    let output = run_fixture(
        "bad-rdp-attached-cms.rdp",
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
fn rdp_eku() {
    let output = run_fixture(
        "bad-rdp-eku.rdp",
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
        "invalid_eku",
        "Invalid extended key usage",
        Some("certificate"),
        None,
    );
}

#[test]
fn rdp_no_eku() {
    let output = run_fixture(
        "bad-rdp-no-eku.rdp",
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
        "invalid_eku",
        "Invalid extended key usage",
        Some("certificate"),
        None,
    );
}

#[test]
fn rdp_key_usage() {
    let output = run_fixture(
        "bad-rdp-key-usage.rdp",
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
        "invalid_key_usage",
        "Invalid key usage",
        Some("certificate"),
        None,
    );
}

#[test]
fn rdp_unsigned() {
    let output = run_fixture(
        "unsigned.rdp",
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
        Some("rdp"),
        None,
    );
}

#[test]
fn rdp_revoked() {
    let output = run_fixture(
        "good.rdp",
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
fn rdp_expired_crl() {
    let output = run_fixture(
        "good.rdp",
        &[
            "verify",
            "--no-system-roots",
            "--roots",
            "fixtures/root.der",
            "--crl",
            "fixtures/expired.crl",
            "--time",
            "1800000000",
        ],
    );
    expect_failure(
        &output,
        1,
        "crl_expired",
        "CRL expired",
        Some("revocation"),
        None,
    );
}

#[test]
fn rdp_untrusted() {
    let output = run_fixture(
        "good.rdp",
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
fn rdp_expired() {
    let output = run_fixture(
        "good.rdp",
        &[
            "verify",
            "--no-system-roots",
            "--roots",
            "fixtures/root.der",
            "--no-revocation",
            "--time",
            "1800020000",
        ],
    );
    expect_failure(
        &output,
        1,
        "certificate_expired",
        "Certificate expired",
        Some("certificate_chain"),
        None,
    );
}

#[test]
fn rdp_independent_nfedera() {
    let output = run_fixture("rdp-independent-nfedera.rdp", INTEGRITY);
    expect_rdp_success(&output);
}

#[test]
fn bad_rdp_independent_setting() {
    let output = run_fixture("bad-rdp-independent-setting.rdp", INTEGRITY);
    expect_failure(
        &output,
        1,
        "invalid_signature",
        "Invalid signature",
        Some("cms"),
        None,
    );
    // `rsa`'s error displays its source where its `std` feature is on, as
    // under `cargo test --locked` (CLI-T006). The texts are its own.
    let error = &output.json["results"][0]["error"];
    let causes: Vec<_> = error["causes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|cause| cause.as_str().unwrap())
        .collect();
    assert!(
        causes.windows(2).all(|pair| !pair[0].ends_with(pair[1])),
        "{causes:?}"
    );
    assert_eq!(error["message"], causes.join(": "));
}

#[test]
fn good_rdp_independent_unsigned_change() {
    let output = run_fixture("good-rdp-independent-unsigned-change.rdp", INTEGRITY);
    expect_rdp_success(&output);
}

#[test]
fn rdp_two_spaces() {
    let output = run_fixture("good-rdp-two-spaces.rdp", TRUSTED);
    expect_rdp_success(&output);
}

#[test]
fn rdp_one_space() {
    let output = run_fixture("good-rdp-one-space.rdp", TRUSTED);
    expect_rdp_success(&output);
}

#[test]
fn rdp_independent_raweb() {
    let output = run_fixture("rdp-independent-raweb.rdp", INTEGRITY);
    expect_rdp_success(&output);
}

#[test]
fn rdp_two_spaces_changed_setting() {
    let output = run_fixture("bad-rdp-two-spaces-setting.rdp", TRUSTED);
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
fn rdp_mixed_spaces() {
    let output = run_fixture("bad-rdp-mixed-spaces.rdp", TRUSTED);
    expect_failure(
        &output,
        1,
        "invalid_rdp",
        "Invalid RDP file",
        Some("rdp"),
        Some("follow no known layout"),
    );
}

#[test]
fn rdp_one_space_at_the_end() {
    let output = run_fixture("bad-rdp-one-space-at-end.rdp", TRUSTED);
    expect_failure(
        &output,
        1,
        "invalid_rdp",
        "Invalid RDP file",
        Some("rdp"),
        Some("follow no known layout"),
    );
}

#[test]
fn rdp_two_spaces_none_at_the_end() {
    let output = run_fixture("bad-rdp-two-spaces-none-at-end.rdp", TRUSTED);
    expect_failure(
        &output,
        1,
        "invalid_rdp",
        "Invalid RDP file",
        Some("rdp"),
        Some("follow no known layout"),
    );
}

#[test]
fn rdp_spaces_after_60() {
    let output = run_fixture("bad-rdp-spaces-after-60.rdp", TRUSTED);
    expect_failure(
        &output,
        1,
        "invalid_rdp",
        "Invalid RDP file",
        Some("rdp"),
        Some("follow no known layout"),
    );
}

#[test]
fn rdp_pe_requires_attributes() {
    let output = run_fixture("bad-rdp-pe-no-attributes.exe", TRUSTED);
    expect_failure(
        &output,
        1,
        "invalid_signature",
        "Invalid signature",
        Some("cms"),
        Some("authenticated attributes"),
    );
}
#[test]
fn rdp_nested_unsupported() {
    let output = run_fixture("bad-rdp-nested.rdp", TRUSTED);
    expect_failure(
        &output,
        1,
        "malformed_cms",
        "Malformed CMS data",
        Some("cms"),
        Some("nested RDP signatures"),
    );
}
#[test]
fn rdp_powershell_comment() {
    let output = run_fixture("good-rdp-powershell-comment.bin", TRUSTED);
    expect_success(&output);
    assert_eq!(output.success().format.as_str(), "powershell_authenticode");
    assert!(output.json["results"][0].get("rdp").is_none());
}

/// A signer acceptable under its second EKU only, whose CA has no CRL: the
/// missing CRL is the result, not the first EKU's path failure, so that
/// `--fetch-crls` can ask for it.
#[test]
fn rdp_eku_retry_reports_the_missing_crl_over_another_ekus_path_failure() {
    let base = [
        "verify",
        "--no-system-roots",
        "--roots",
        "fixtures/root.der",
        "--time",
        "1800000000",
        "--crl",
        "fixtures/good.crl",
    ];
    let output = run_fixture("good-rdp-eku-retry-ca.rdp", &base);
    assert_eq!(output.exit_code, 1);
    let error = &output.json["results"][0]["error"];
    assert_eq!(error["code"], "revocation_unknown");
    assert_eq!(
        error["details"]["certificates_without_crl"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    // The chosen usage's own error, with no other usage's messages.
    assert_eq!(
        error["causes"],
        serde_json::json!(["no usable authoritative CRL for a certificate on the path"])
    );
    let mut with_crl = base.to_vec();
    with_crl.extend(["--crl", "fixtures/rdp-eku-retry-ca.crl"]);
    expect_rdp_success(&run_fixture("good-rdp-eku-retry-ca.rdp", &with_crl));
}

/// A signer revoked under its second EKU, whose first EKU fails on the path:
/// the revocation is definite and is reported over the EKU failure.
#[test]
fn rdp_a_revoked_usage_is_reported_over_another_usages_eku_failure() {
    let output = run_fixture(
        "good-rdp-eku-retry-ca.rdp",
        &[
            "verify",
            "--no-system-roots",
            "--roots",
            "fixtures/root.der",
            "--time",
            "1800000000",
            "--crl",
            "fixtures/good.crl",
            "--crl",
            "fixtures/rdp-eku-retry-ca-revoked.crl",
        ],
    );
    assert_eq!(output.exit_code, 1);
    let error = &output.json["results"][0]["error"];
    assert_eq!(error["code"], "certificate_revoked");
    // The revocation is the usage's own error, not another error type's
    // source, so its causes are its message alone; the engine unit test
    // `a_revoked_usage_from_a_fixture_is_not_another_errors_source` fails
    // if that changes.
    assert_eq!(
        error["causes"],
        serde_json::json!([
            "certificate chain validation failed: a certificate in the path is revoked"
        ])
    );
}

#[test]
fn rdp_multiple_accepted_ekus_preserves_certificate_metadata() {
    let output = run_fixture("good-rdp-multiple-ekus.rdp", TRUSTED);
    expect_rdp_success(&output);
    // The command's JSON names the signer; the library gives its certificate.
    let verification = verify_library_as("good-rdp-multiple-ekus.rdp", TRUSTED).unwrap();
    let signer = verification.signatures()[0].result().unwrap().signer();
    assert_eq!(
        output.json["results"][0]["signatures"][0]["signer"]["sha256"],
        signer.sha256()
    );
    let eku = signer.extended_key_usage().unwrap().unwrap();
    assert_eq!(
        eku.usages
            .iter()
            .map(|u| u.oid.as_str())
            .collect::<Vec<_>>(),
        ["1.3.6.1.5.5.7.3.3", "1.3.6.1.5.5.7.3.1"]
    );
    let report = serde_json::to_value(rssig_engine::inspect::certificate(signer)).unwrap();
    assert_eq!(
        report["extended_key_usage"]["usages"][1]["oid"],
        "1.3.6.1.5.5.7.3.1"
    );
}

/// POLICY-005 for RDP: a timestamped RDP signature reports the
/// critical-TSA-EKU requirement in force, off by default and on under
/// `--require-critical-tsa-eku`, whose TSA-003 check its critical, exclusive
/// TSA EKUs pass.
#[test]
fn rdp_reports_the_critical_tsa_eku_requirement() {
    for input in ["good-rdp-rfc3161.rdp", "good-rdp-countersignature.rdp"] {
        for (flag, required) in [(None, false), (Some("--require-critical-tsa-eku"), true)] {
            let output = run_fixture(input, &rdp_tsa_args(flag));
            expect_rdp_success(&output);
            let result = &output.json["results"][0];
            assert_eq!(
                result["policy"]["require_critical_tsa_eku"], required,
                "{input}"
            );
            assert!(result["signatures"][0].get("timestamp").is_some());
            let eku = tsa_eku(input, &rdp_tsa_args(flag));
            assert!(eku.critical, "{input}");
        }
    }
}

/// TSA-003 in RDP, through the same timestamp check as every format: a TSA
/// extKeyUsage holding only timeStamping verifies when it is not critical,
/// and fails `tsa_eku_not_critical` under `--require-critical-tsa-eku`. The
/// report shows the fixture's assumption: the EKU is timeStamping alone and
/// not critical.
#[test]
fn rdp_tsa_eku_noncritical_follows_the_critical_tsa_eku_policy() {
    for (input, kind) in [
        ("good-rdp-rfc3161-tsa-eku-noncritical.rdp", "rfc3161"),
        (
            "good-rdp-countersignature-tsa-eku-noncritical.rdp",
            "pkcs9_countersignature",
        ),
    ] {
        let output = run_fixture(input, &rdp_tsa_args(None));
        expect_rdp_success(&output);
        let ts = &output.json["results"][0]["signatures"][0]["timestamp"];
        assert_eq!(ts["kind"], kind, "{input}");
        let eku = tsa_eku(input, &rdp_tsa_args(None));
        assert!(!eku.critical, "{input}");
        assert_eq!(eku.usages.len(), 1, "{input}");
        assert_eq!(eku.usages[0].oid, "1.3.6.1.5.5.7.3.8", "{input}");
        let output = run_fixture(input, &rdp_tsa_args(Some("--require-critical-tsa-eku")));
        assert_eq!(output.exit_code, 1, "{input}");
        let error = &output.json["results"][0]["error"];
        assert_eq!(error["code"], "invalid_eku", "{input}");
        assert_eq!(error["stage"], "timestamp", "{input}");
        assert_eq!(
            error["details"]["reason"], "tsa_eku_not_critical",
            "{input}"
        );
    }
}

/// Trusted verification with the test root and CRL, plus `flag`.
fn rdp_tsa_args(flag: Option<&'static str>) -> Vec<&'static str> {
    let mut args = vec![
        "verify",
        "--no-system-roots",
        "--roots",
        "fixtures/root.der",
        "--crl",
        "fixtures/good.crl",
        "--time",
        "1800000000",
    ];
    args.extend(flag);
    args
}
