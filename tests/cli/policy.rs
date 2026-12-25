use super::support::*;
#[test]
fn policy_modes_are_explicit_in_serialized_results() {
    for (args, trusted, revocation) in [
        (TRUSTED, true, true),
        (TRUSTED_NO_REVOCATION, true, false),
        (INTEGRITY, false, false),
    ] {
        let output = run_fixture("good-pe64.exe", args);
        expect_success(&output);
        let policy = &output.json["results"][0]["policy"];
        assert_eq!(policy["validation_time"], 1800000000u64);
        assert_eq!(policy["trust"], if trusted { "roots" } else { "none" });
        assert_eq!(
            policy["revocation"],
            if revocation { "crl" } else { "none" }
        );
    }
}
#[test]
fn repeated_verification_has_identical_serialized_evidence() {
    let first = run_fixture("good-pe64.exe", TRUSTED);
    let second = run_fixture("good-pe64.exe", TRUSTED);
    expect_success(&first);
    expect_success(&second);
    assert_eq!(first.json, second.json);
    assert_eq!(first.json["results"][0]["policy"]["trust"], "roots");
    assert_eq!(first.json["results"][0]["policy"]["revocation"], "crl");
}
#[test]
fn core_policy_matches_cli_serialized_result() {
    let output = run_fixture("good-pe64.exe", TRUSTED);
    expect_success(&output);
    assert_eq!(output.json["results"][0]["policy"]["trust"], "roots");
    assert_eq!(output.json["results"][0]["policy"]["revocation"], "crl");
}
/// POLICY-009: integrity-only verification builds no certificate path, so a
/// signer past its notAfter still verifies there, while a revocation-disabled
/// run, which builds the path, rejects it at the same time because a
/// certificate of the path has expired (the signer's and the root's notAfter
/// are both before it; `time-006-expired-untimestamped`).
#[test]
fn integrity_only_judges_no_certificate_time() {
    let output = run_fixture(
        "good-pe64.exe",
        &["verify", "--integrity-only", "--time", "1800020000"],
    );
    expect_success(&output);
    let policy = &output.json["results"][0]["policy"];
    assert_eq!(policy["trust"], "none");
    assert_eq!(policy["revocation"], "none");
    assert_eq!(output.json["results"][0]["signatures"][0]["verified"], true);
    let without_revocation = run_fixture("good-pe64.exe", AFTER_CERTIFICATE_EXPIRY);
    assert_eq!(
        without_revocation.failure().code,
        rssig_engine::domain::ErrorCode::CertificateExpired
    );
}
/// POLICY-008: a CRL supplied with `--no-revocation` is loaded but decides
/// nothing: the CRL that revokes the signer in a trusted run leaves it
/// verified, with `policy.revocation` `none`.
#[test]
fn a_crl_supplied_without_revocation_decides_nothing() {
    let revoked = run_fixture("good-pe64.exe", REVOKED);
    assert_eq!(
        revoked.failure().code,
        rssig_engine::domain::ErrorCode::CertificateRevoked
    );
    let arguments = [REVOKED, &["--no-revocation"]].concat();
    let output = run_fixture("good-pe64.exe", &arguments);
    expect_success(&output);
    let policy = &output.json["results"][0]["policy"];
    assert_eq!(policy["trust"], "roots");
    assert_eq!(policy["revocation"], "none");
    assert_eq!(output.json["results"][0]["signatures"][0]["verified"], true);
    let verification = verify_library_as("good-pe64.exe", &arguments).unwrap();
    let revocation = first_verified(&verification).path().unwrap().revocation();
    assert_eq!(
        revocation.status,
        rssig_engine::domain::RevocationStatus::NotChecked
    );
    assert_eq!(revocation.method, None);
}
/// POLICY-011: a bundle member's answer reports the mode of the run as the
/// bundle's own does.
#[test]
fn a_bundle_members_signatures_report_the_mode() {
    for (args, trusted, revocation) in [
        (TRUSTED, true, true),
        (TRUSTED_NO_REVOCATION, true, false),
        (INTEGRITY, false, false),
    ] {
        let output = run_fixture("good.appxbundle", args);
        expect_success(&output);
        let result = &output.json["results"][0];
        let member = &result["appx"]["bundle_packages"][0]["verification"];
        for answer in [result, member] {
            let policy = &answer["policy"];
            assert_eq!(policy["trust"], if trusted { "roots" } else { "none" });
            assert_eq!(
                policy["revocation"],
                if revocation { "crl" } else { "none" }
            );
            let signature = &answer["signatures"][0];
            assert_eq!(signature["verified"], true);
            assert_eq!(signature.get("path").is_some(), trusted);
            assert_eq!(signature.get("time").is_some(), trusted);
        }
    }
}
/// POLICY-008 and POLICY-009: `--integrity-only` refuses every trust input,
/// `--no-revocation` and `--require-critical-tsa-eku`, and `--no-revocation`
/// refuses `--fetch-crls`, as argument errors before anything is read.
/// `--no-revocation` keeps `--crl` (`a_crl_supplied_without_revocation_decides_nothing`).
#[test]
fn a_lowered_mode_refuses_the_options_of_another_mode() {
    for (arguments, fragment) in [
        (
            &["--integrity-only", "--roots", "fixtures/root.der"][..],
            "'--integrity-only' cannot be used with '--roots",
        ),
        (
            &["--integrity-only", "--no-system-roots"],
            "'--integrity-only' cannot be used with '--no-system-roots'",
        ),
        (
            &["--integrity-only", "--crl", "fixtures/good.crl"],
            "'--integrity-only' cannot be used with '--crl",
        ),
        (
            &["--integrity-only", "--no-revocation"],
            "'--integrity-only' cannot be used with '--no-revocation'",
        ),
        (
            &["--integrity-only", "--fetch-crls"],
            "'--integrity-only' cannot be used with '--fetch-crls'",
        ),
        (
            &["--integrity-only", "--require-critical-tsa-eku"],
            "'--integrity-only' cannot be used with '--require-critical-tsa-eku'",
        ),
        (
            &["--no-revocation", "--fetch-crls"],
            "'--no-revocation' cannot be used with '--fetch-crls'",
        ),
    ] {
        let mut command = vec!["verify", "--time", "1800000000"];
        command.extend(arguments);
        expect_command_error("good-pe64.exe", &command, fragment);
    }
}
/// POLICY-009: the checks that need no path still run under integrity-only
/// verification: an MSIX/AppX signer whose subject is not the manifest's
/// Publisher fails there as in a trusted run (`appx-003-mismatch`).
#[test]
fn integrity_only_still_checks_the_appx_publisher() {
    assert_eq!(
        run_fixture("bad-appx-publisher.msix", INTEGRITY)
            .failure()
            .code,
        rssig_engine::domain::ErrorCode::AppxPublisherMismatch
    );
}
/// POLICY-010: in one trusted batch, which shares one `TrustStore`, a file
/// verified again after other files failed gets the same result: one that
/// fails before the store is used (a digest mismatch) and one that fails in
/// the path search over the store (an issuer's signature that does not
/// verify).
#[test]
fn a_trusted_batch_gives_a_repeated_input_the_same_result() {
    let mut arguments = TRUSTED.to_vec();
    arguments.extend([
        "fixtures/good-pe64.exe",
        "fixtures/bad-image-digest.exe",
        "fixtures/bad-certificate-signature.exe",
    ]);
    let output = run_fixture("good-pe64.exe", &arguments);
    let results = output.json["results"].as_array().unwrap();
    assert_eq!(results.len(), 4);
    assert_eq!(results[0]["ok"], true);
    assert_eq!(results[1]["error"]["code"], "image_digest_mismatch");
    assert_eq!(results[2]["error"]["code"], "certificate_chain_invalid");
    assert_eq!(results[2]["error"]["stage"], "certificate_chain");
    assert_eq!(results[0], results[3]);
    assert_eq!(results[0]["policy"]["revocation"], "crl");
}
