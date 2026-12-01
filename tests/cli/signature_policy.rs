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
/// own outcomes; the bundle binds it through a signer verified on both sides.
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

/// POLICY-002: under `any` a bundle member binds to the bundle through any
/// certificate that verified on both sides, compared by its SHA-256; under
/// `all` through the two primaries. A certificate that appears on both sides
/// but failed on one never binds.
#[test]
fn a_bundle_member_binds_through_a_signer_verified_on_both_sides() {
    let any = with(TRUSTED_CRL, &["--signatures", "any"]);
    let members = |bundle: &rssig_engine::domain::VerificationBundle| {
        bundle
            .appx
            .as_ref()
            .unwrap()
            .bundle_packages
            .as_ref()
            .unwrap()[0]
            .verification
            .signatures
            .iter()
            .map(|s| s.certificate_sha256.clone())
            .collect::<Vec<_>>()
    };
    let signers = |bundle: &rssig_engine::domain::VerificationBundle| {
        bundle
            .signatures
            .iter()
            .map(|s| s.certificate_sha256.clone())
            .collect::<Vec<_>>()
    };
    // The test publisher (A) signs `good.msixbundle`; the second certificate
    // (B) has its subject and another key.
    let a = run_fixture("good.msixbundle", &any).success().signatures[0]
        .certificate_sha256
        .clone();

    // Bundle: A fails, B verifies. Member: A and B verify. B binds.
    let output = run_fixture("policy-appxbundle-shared-nested-signer.msixbundle", &any);
    expect_success(&output);
    let bundle = output.success();
    let b = signers(bundle)[0].clone();
    assert_ne!(a, b);
    assert_eq!(signers(bundle), std::slice::from_ref(&b));
    assert!(!bundle.signature_outcomes[0].verified);
    assert_eq!(members(bundle), [a.clone(), b.clone()]);
    let all = failure(&run_fixture(
        "policy-appxbundle-shared-nested-signer.msixbundle",
        TRUSTED_CRL,
    ));
    assert_eq!(
        (all.code, all.stage),
        (ErrorCode::InvalidSignature, Stage::Cms)
    );
    assert!(!all.details.contains_key("bundle_package"));

    // Bundle: A and B verify. Member: B alone. `any` binds through B; `all`
    // compares the primaries, A and B, as before.
    let output = run_fixture(
        "policy-appxbundle-member-signed-by-nested-signer.msixbundle",
        &any,
    );
    expect_success(&output);
    let bundle = output.success();
    assert_eq!(signers(bundle), [a.clone(), b.clone()]);
    let der = |report: &rssig_engine::domain::SignatureReport| {
        let hex = &report.certificate.der_hex;
        (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect::<Vec<u8>>()
    };
    let (a_der, b_der) = (der(&bundle.signatures[0]), der(&bundle.signatures[1]));
    // Which of A and B each side's own signature (AppxSignature.p7x, primary
    // and nested signatures with their certificates) carries, as the cases
    // below assume: the failed or merely embedded certificate is there.
    let carries = |input: &str| {
        let bytes = std::fs::read(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/fixtures")
                .join(input),
        )
        .unwrap();
        let bundle = rssig_engine::parse::Appx::parse(&bytes).unwrap();
        let packages = bundle.bundle_packages().unwrap();
        let member = rssig_engine::parse::Appx::parse(packages[0].bytes).unwrap();
        let holds = |signature: &[u8]| {
            [&a_der, &b_der].map(|cert| signature.windows(cert.len()).any(|w| w == cert.as_slice()))
        };
        (holds(bundle.signature()), holds(member.signature()))
    };
    for (input, bundle_carries, member_carries) in [
        (
            "policy-appxbundle-shared-nested-signer.msixbundle",
            [true, true],
            [true, true],
        ),
        (
            "policy-appxbundle-other-signer.msixbundle",
            [true, true],
            [true, false],
        ),
        (
            "policy-appxbundle-child-other-signer.msixbundle",
            [true, false],
            [true, true],
        ),
        (
            "policy-appxbundle-member-signed-by-embedded-certificate.msixbundle",
            [true, true],
            [false, true],
        ),
    ] {
        assert_eq!(carries(input), (bundle_carries, member_carries), "{input}");
    }
    assert_eq!(members(bundle), std::slice::from_ref(&b));
    let all = failure(&run_fixture(
        "policy-appxbundle-member-signed-by-nested-signer.msixbundle",
        TRUSTED_CRL,
    ));
    assert_eq!(
        (all.code, all.stage),
        (ErrorCode::AppxPublisherMismatch, Stage::Appx)
    );
    assert_eq!(all.details["bundle_certificate_sha256"], a.as_str());
    assert_eq!(all.details["package_certificate_sha256"], b.as_str());

    // A appears on both sides but failed on one: in the bundle
    // (`policy-appxbundle-other-signer`) or in the member
    // (`policy-appxbundle-child-other-signer`); or B appears in the bundle
    // only as an embedded certificate. Nothing binds.
    for (input, bundle_signer, package_signer) in [
        ("policy-appxbundle-other-signer.msixbundle", &b, &a),
        ("policy-appxbundle-child-other-signer.msixbundle", &a, &b),
        // B only embedded beside A's verified bundle signature.
        (
            "policy-appxbundle-member-signed-by-embedded-certificate.msixbundle",
            &a,
            &b,
        ),
    ] {
        let error = failure(&run_fixture(input, &any));
        assert_eq!(
            (error.code, error.stage),
            (ErrorCode::AppxPublisherMismatch, Stage::Appx),
            "{input}"
        );
        assert_eq!(error.details["file_name"], "neutral.appx", "{input}");
        assert_eq!(
            error.details["bundle_certificate_sha256"],
            bundle_signer.as_str(),
            "{input}"
        );
        assert_eq!(
            error.details["package_certificate_sha256"],
            package_signer.as_str(),
            "{input}"
        );
    }
    let all = failure(&run_fixture(
        "policy-appxbundle-child-other-signer.msixbundle",
        TRUSTED_CRL,
    ));
    assert_eq!(
        (all.code, all.stage),
        (ErrorCode::InvalidSignature, Stage::Cms)
    );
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
