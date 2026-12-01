//! POLICY-001 to POLICY-004: `--signatures all|any` and the per-signature
//! outcomes in the serialized result.
use super::support::*;
use rssig_engine::domain::{ErrorCode, FileResult, SignaturePolicy, Stage};

const TRUSTED_CRL: &[&str] = &[
    "verify",
    "--no-system-roots",
    "--roots",
    "fixtures/root.der",
    "--crl",
    "fixtures/good.crl",
    "--time",
    "1800000000",
];

fn with(base: &[&'static str], extra: &[&'static str]) -> Vec<&'static str> {
    [base, extra].concat()
}

fn failure(output: &Output) -> rssig_engine::domain::VerificationError {
    let report: rssig_engine::domain::CommandReport<FileResult> =
        serde_json::from_value(output.json.clone()).unwrap();
    match report.results.into_iter().next().unwrap() {
        FileResult::Failure(failure) => failure.error,
        FileResult::Success(_) => panic!("expected a verification failure"),
    }
}

/// `all` is the default and keeps today's results: every fixture with a
/// nested signature, good or bad, serializes the same with no flag and with
/// `--signatures all`, and names the policy `all`.
#[test]
fn all_is_the_default_and_names_itself() {
    // Whether the result names the policy: every success and every
    // signature's failure does; a fatal error (here the nesting limit) does not.
    for (input, arguments, named) in [
        ("good-nested.exe", TRUSTED_CRL, true),
        ("bad-nested-signature.exe", INTEGRITY, true),
        ("msi-good-nested.msi", INTEGRITY, true),
        ("msi-bad-nested-signature.msi", INTEGRITY, true),
        ("good-cab-nested.cab", INTEGRITY, true),
        ("good-appx-nested.msix", INTEGRITY, true),
        ("bad-powershell-nested.ps1", INTEGRITY, true),
        ("bad-cms-duplicate-nested.exe", TRUSTED_CRL, true),
        ("limit-depth-9-malformed.exe", TRUSTED_CRL, false),
    ] {
        let default = run_fixture(input, arguments);
        let explicit = run_fixture(input, &with(arguments, &["--signatures", "all"]));
        assert_eq!(default.json, explicit.json, "{input}");
        assert_eq!(default.exit_code, explicit.exit_code, "{input}");
        let result = &default.json["results"][0];
        let policy = if result["ok"] == true {
            &result["signature_policy"]
        } else {
            &result["error"]["signature_policy"]
        };
        if named {
            assert_eq!(policy, "all", "{input}");
        } else {
            assert!(policy.is_null(), "{input}: {policy}");
        }
    }
    let output = run_fixture("good-nested.exe", TRUSTED_CRL);
    assert_eq!(output.success().signature_policy, SignaturePolicy::All);
}

/// Under `any` a passing file lists every signature in file order, and the
/// verified outcomes line up, in order, with `signatures`.
#[test]
fn any_lists_every_outcome_and_the_verified_ones_line_up_with_the_reports() {
    let output = run_fixture(
        "policy-good-primary-untrusted-then-bad-nested.exe",
        &with(TRUSTED_CRL, &["--signatures", "any"]),
    );
    expect_success(&output);
    let bundle = output.success();
    assert_eq!(bundle.signature_policy, SignaturePolicy::Any);
    let outcomes = &bundle.signature_outcomes;
    assert_eq!(outcomes.len(), 3);
    assert_eq!(
        outcomes.iter().map(|o| o.nested_depth).collect::<Vec<_>>(),
        [0, 1, 1]
    );
    assert_eq!(
        outcomes.iter().map(|o| o.parent).collect::<Vec<_>>(),
        [None, Some(0), Some(0)]
    );
    assert!(outcomes[0].verified && outcomes[0].error.is_none());
    let errors: Vec<_> = outcomes[1..]
        .iter()
        .map(|o| {
            assert!(!o.verified);
            let error = o.error.as_ref().unwrap();
            // An outcome's error never carries outcomes of its own.
            assert!(error.signature_outcomes.is_none() && error.signature_policy.is_none());
            (error.code, error.stage)
        })
        .collect();
    assert_eq!(
        errors,
        [
            (ErrorCode::UntrustedRoot, Stage::CertificateChain),
            (ErrorCode::InvalidSignature, Stage::Cms)
        ]
    );
    let verified: Vec<_> = outcomes.iter().filter(|o| o.verified).collect();
    assert_eq!(verified.len(), bundle.signatures.len());
    for (outcome, report) in verified.iter().zip(&bundle.signatures) {
        assert_eq!(outcome.nested_depth, report.nested_depth);
    }
}

/// When `any` fails, the file's error is the primary signature's, and it
/// carries every outcome; the nested failure is only an outcome.
#[test]
fn a_failing_any_reports_the_primarys_error_with_every_outcome() {
    let output = run_fixture(
        "policy-bad-primary-untrusted-nested.exe",
        &with(TRUSTED_CRL, &["--signatures", "any"]),
    );
    expect_failure(
        &output,
        1,
        "invalid_signature",
        "Invalid signature",
        Some("cms"),
        None,
    );
    let error = failure(&output);
    assert_eq!(error.signature_policy, Some(SignaturePolicy::Any));
    let outcomes = error.signature_outcomes.as_ref().unwrap();
    assert_eq!(outcomes.len(), 2);
    let primary = outcomes[0].error.as_ref().unwrap();
    assert_eq!(
        (
            primary.code,
            primary.stage,
            &primary.message,
            &primary.details
        ),
        (error.code, error.stage, &error.message, &error.details)
    );
    assert_eq!(
        outcomes[1].error.as_ref().unwrap().code,
        ErrorCode::UntrustedRoot
    );
    // The same file under `all` stops at the primary.
    let all = failure(&run_fixture(
        "policy-bad-primary-untrusted-nested.exe",
        TRUSTED_CRL,
    ));
    assert_eq!((all.code, all.stage), (error.code, error.stage));
    assert_eq!(all.signature_policy, Some(SignaturePolicy::All));
    assert_eq!(all.signature_outcomes.unwrap().len(), 1);
}

/// A bundle member applies the policy to its own signatures and reports its
/// own outcomes; the bundle binds it through its first verified signature.
#[test]
fn a_bundle_member_applies_the_policy_to_its_own_signatures() {
    let output = run_fixture(
        "policy-appxbundle-child-bad-primary.msixbundle",
        &with(TRUSTED_CRL, &["--signatures", "any"]),
    );
    expect_success(&output);
    let bundle = output.success();
    let members = bundle
        .appx
        .as_ref()
        .unwrap()
        .bundle_packages
        .as_ref()
        .unwrap();
    let member = &members[0].verification;
    assert_eq!(member.signature_policy, SignaturePolicy::Any);
    assert_eq!(member.signatures.len(), 1);
    assert_eq!(member.signatures[0].nested_depth, 1);
    assert_eq!(
        member.signatures[0].certificate_sha256,
        bundle.signatures[0].certificate_sha256
    );
    assert!(!member.signature_outcomes[0].verified);
    // Under `all` the member's primary failure is the file's error, named by
    // the member it came from.
    let all = failure(&run_fixture(
        "policy-appxbundle-child-bad-primary.msixbundle",
        TRUSTED_CRL,
    ));
    assert_eq!(all.code, ErrorCode::InvalidSignature);
    assert_eq!(all.details["bundle_package"], "neutral.appx");
}

#[test]
fn an_unknown_signature_policy_is_an_argument_error() {
    expect_command_error(
        "good-pe64.exe",
        &["verify", "--integrity-only", "--signatures", "some"],
        "--signatures",
    );
}
