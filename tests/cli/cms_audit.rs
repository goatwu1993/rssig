use super::support::*;
#[test]
fn cms_structure_and_binding() {
    let args = [
        "verify",
        "--no-system-roots",
        "--roots",
        "fixtures/root.der",
        "--crl",
        "fixtures/good.crl",
        "--time",
        "1800000000",
    ];
    let good = run_fixture("good-cms-structure.exe", &args);
    assert_eq!(good.exit_code, 0);
    for (file, code) in [
        ("bad-cms-signeddata-version.exe", "malformed_cms"),
        ("bad-cms-signer-version.exe", "invalid_signature"),
        ("bad-cms-value-order.exe", "invalid_signature"),
        ("bad-cms-ecdsa-parameters.exe", "invalid_signature"),
    ] {
        let out = run_fixture(file, &args);
        assert_eq!(out.exit_code, 1, "{file}");
        assert_eq!(out.json["results"][0]["error"]["code"], code);
        assert_eq!(out.json["results"][0]["error"]["stage"], "cms");
    }
}

#[test]
fn cms_attribute_multiplicity() {
    let args = [
        "verify",
        "--no-system-roots",
        "--roots",
        "fixtures/root.der",
        "--crl",
        "fixtures/good.crl",
        "--time",
        "1800000000",
    ];
    for file in [
        "good-cms-duplicate-unknown-signed.exe",
        "good-cms-duplicate-unknown-unsigned.exe",
    ] {
        let out = run_fixture(file, &args);
        assert_eq!(out.exit_code, 0, "{file}: {}", out.json);
    }
    for file in [
        "bad-cms-duplicate-content-type.exe",
        "bad-cms-duplicate-message-digest.exe",
        "bad-cms-duplicate-signing-time.exe",
        "bad-cms-duplicate-nested.exe",
        "bad-cms-empty-attribute-value.exe",
    ] {
        let out = run_fixture(file, &args);
        assert_eq!(out.exit_code, 1, "{file}");
        let error = &out.json["results"][0]["error"];
        assert_eq!(error["code"], "invalid_signature", "{file}: {error}");
        assert_eq!(error["stage"], "cms", "{file}");
    }
    // A signer with two timestamps is rejected by TSA-004, not by the CMS layer.
    for file in ["tsa-duplicate-rfc.exe", "tsa-duplicate-counter.exe"] {
        let out = run_fixture(file, &args);
        assert_eq!(out.exit_code, 1, "{file}");
        let error = &out.json["results"][0]["error"];
        assert_eq!(error["code"], "invalid_timestamp", "{file}: {error}");
        assert_eq!(error["stage"], "timestamp", "{file}");
    }
}

#[test]
fn legacy_countersignature_content_type() {
    // CMS-006 and POLICY-006: a countersignature must omit contentType unless
    // `--allow-countersignature-content-type` lets a legacy Authenticode one
    // carry id-data (Microsoft's legacy timestamps do); any other value, and
    // id-data in an RDP countersignature or an RFC 3161 token, fails even
    // with it. CMS-009: a second value or a second attribute fails.
    const FLAG: &str = "--allow-countersignature-content-type";
    let args = |flag: bool| {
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
        if flag {
            args.insert(1, FLAG);
        }
        args
    };
    // Verifies, reporting whether the allowance was in force.
    for (file, flag) in [
        ("good-countersignature.exe", false),
        ("good-countersignature.exe", true),
        ("good-countersignature-content-type-data.exe", true),
    ] {
        let out = run_fixture(file, &args(flag));
        assert_eq!(out.exit_code, 0, "{file} {flag}: {}", out.json);
        let result = &out.json["results"][0];
        assert_eq!(
            result["allow_countersignature_content_type"], flag,
            "{file}"
        );
        let signature = &result["signatures"][0];
        assert_eq!(
            signature["timestamp_verification"]["kind"], "pkcs9_countersignature",
            "{file}"
        );
        assert_eq!(signature["timestamp"], 1_800_000_000u64, "{file}");
    }
    for (file, flag, detail, reason) in [
        (
            "good-countersignature-content-type-data.exe",
            false,
            "countersignature must omit contentType",
            Some("countersignature_content_type_not_allowed"),
        ),
        (
            "bad-countersignature-content-type-signed-data.exe",
            true,
            "countersignature contentType must be id-data",
            Some("countersignature_content_type_not_id_data"),
        ),
        (
            "bad-countersignature-content-type-not-oid.exe",
            true,
            "countersignature contentType must be id-data",
            Some("countersignature_content_type_not_id_data"),
        ),
        (
            "bad-countersignature-content-type-two-values.exe",
            true,
            "expected single CMS attribute value",
            None,
        ),
        (
            "bad-countersignature-content-type-repeated.exe",
            true,
            "duplicate CMS attribute",
            None,
        ),
        // The allowance is the legacy Authenticode countersignature's alone.
        (
            "bad-rfc3161-token-content-type-data.exe",
            true,
            "signed contentType mismatch",
            None,
        ),
        (
            "bad-rdp-countersignature-content-type-data.rdp",
            true,
            "countersignature must omit contentType",
            Some("countersignature_content_type_not_allowed"),
        ),
    ] {
        let out = run_fixture(file, &args(flag));
        assert_eq!(out.exit_code, 1, "{file}");
        let error = &out.json["results"][0]["error"];
        assert_eq!(error["code"], "invalid_timestamp", "{file}: {error}");
        assert_eq!(error["stage"], "timestamp", "{file}");
        assert_eq!(error["detail"], detail, "{file}");
        assert_eq!(
            error["details"].get("reason").and_then(|r| r.as_str()),
            reason,
            "{file}"
        );
    }
}

#[test]
fn legacy_countersignature_signing_time() {
    // TSA-010: a legacy countersignature needs a signingTime, with or without
    // `--allow-countersignature-content-type` (the option lets contentType
    // id-data past CMS-006, and a SignerInfo of that shape still needs the
    // time). TSA-005: the value must be a Time. CMS-009: a second attribute
    // or a second value fails.
    let args = |flag: bool| {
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
        if flag {
            args.insert(1, "--allow-countersignature-content-type");
        }
        args
    };
    for flag in [false, true] {
        let out = run_fixture("good-countersignature.exe", &args(flag));
        assert_eq!(out.exit_code, 0, "{flag}: {}", out.json);
        let verification = &out.json["results"][0]["signatures"][0]["timestamp_verification"];
        assert_eq!(verification["kind"], "pkcs9_countersignature");
        assert_eq!(verification["signing_time"], 1_800_000_000u64);
    }
    let out = run_fixture("good-countersignature-content-type-data.exe", &args(true));
    assert_eq!(out.exit_code, 0, "{}", out.json);
    for (file, flag, detail) in [
        (
            "bad-countersignature-signing-time-missing.exe",
            false,
            Some("countersignature lacks signingTime"),
        ),
        (
            "bad-countersignature-signing-time-missing.exe",
            true,
            Some("countersignature lacks signingTime"),
        ),
        (
            "bad-countersignature-signing-time-missing-content-type-data.exe",
            true,
            Some("countersignature lacks signingTime"),
        ),
        (
            "bad-countersignature-signing-time-not-time.exe",
            false,
            Some("invalid timestamp time encoding"),
        ),
        (
            "bad-countersignature-signing-time-repeated.exe",
            false,
            Some("duplicate CMS attribute"),
        ),
        (
            "bad-countersignature-signing-time-two-values.exe",
            false,
            Some("expected single CMS attribute value"),
        ),
    ] {
        let out = run_fixture(file, &args(flag));
        assert_eq!(out.exit_code, 1, "{file} {flag}");
        let error = &out.json["results"][0]["error"];
        assert_eq!(error["code"], "invalid_timestamp", "{file} {flag}: {error}");
        assert_eq!(error["stage"], "timestamp", "{file} {flag}");
        if let Some(detail) = detail {
            assert_eq!(error["detail"], detail, "{file} {flag}");
        }
        // No policy reason: the failure is the signingTime's, not contentType's.
        assert!(error["details"].get("reason").is_none(), "{file} {flag}");
    }
}

/// CMS-016 (INSPECT-T004): an OID of the SignedData envelope is read as a DER
/// OID, so a valid one const-oid refused or misread is judged on what it
/// names, and one that is no DER OID is `malformed_cms`.
#[test]
fn envelope_oids_are_read_as_written() {
    // A digestAlgorithms entry that is a valid OID no digest names: it was
    // `malformed_cms` (`2a 03`) or read as another OID (`2a ff ff ff ff 0f`);
    // now it is the unsupported algorithm it is.
    for (file, oid) in [
        ("oid-digest-set-short.exe", "1.2.3"),
        ("oid-digest-set-wide-arc.exe", "1.2.34359738255"),
    ] {
        let output = run_fixture(file, INTEGRITY);
        expect_failure(
            &output,
            1,
            "unsupported_algorithm",
            "Unsupported algorithm",
            Some("cms"),
            Some("unsupported"),
        );
        let details = &output.json["results"][0]["error"]["details"];
        assert_eq!(details["oid"], oid, "{file}");
    }
    // Not DER (`2a 80 01`): the envelope is malformed, wherever the OID sits.
    for file in [
        "oid-digest-set-non-minimal.exe",
        "oid-content-type-non-minimal.exe",
        "oid-other-choice-non-minimal.exe",
        "oid-opaque-choice-non-minimal.exe",
    ] {
        let output = run_fixture(file, INTEGRITY);
        expect_failure(
            &output,
            1,
            "malformed_cms",
            "Malformed CMS data",
            Some("cms"),
            Some("malformed"),
        );
    }
    // A content type that is a valid OID but not SpcIndirectDataContent is no
    // Authenticode signature, not a malformed OID.
    let output = run_fixture("oid-content-type-short.exe", INTEGRITY);
    expect_failure(
        &output,
        1,
        "malformed_cms",
        "Malformed CMS data",
        Some("cms"),
        Some("not an Authenticode signature"),
    );
}

/// CMS-016 (INSPECT-T004): a valid OID in an opaque CertificateChoice, which
/// is never a signer or a chain candidate, does not fail the file (CMS-012).
#[test]
fn a_valid_oid_in_an_opaque_certificate_choice_does_not_fail_the_file() {
    for file in ["oid-other-choice-short.exe", "oid-opaque-choice-short.exe"] {
        let output = run_fixture(file, INTEGRITY);
        assert_eq!(output.exit_code, 0, "{file}: {}", output.json);
    }
}

/// CMS-018: an Authenticode SignedData names one digest algorithm, its one
/// signer's, and its signed content digests the file with it, in every
/// Authenticode format. Each fixture fails at CMS-018's check (its message,
/// which runs once the signer's signature has verified), under `all` and
/// `any` alike for a primary with no other signature; a primary or nested
/// signature that breaks the rule is its own failure, which `any` sets aside
/// when another signature verifies. Without `--allow-sha1`, a SHA-1 image
/// digest is still refused first (ALG-001). The SHA-1, SHA-384 and SHA-512
/// generated fixtures, which a SHA-256 signer signed before CMS-018, verify
/// with a signer digesting as their content does.
#[test]
fn an_authenticode_signature_names_its_signers_digest_algorithm_alone() {
    use rssig_engine::domain::{ErrorCode, Stage};
    let trusted = [
        "verify",
        "--no-system-roots",
        "--roots",
        "fixtures/root.der",
        "--crl",
        "fixtures/good.crl",
        "--time",
        "1800000000",
    ];
    let with = |extra: &[&'static str]| [&trusted[..], extra].concat();
    let listed =
        "Authenticode SignedData digestAlgorithms must hold the signer's digest algorithm alone";
    let content = "Authenticode signed content digest algorithm must be the signer's";
    let rejects = |input: &str, arguments: &[&str], message: &str| {
        let out = run_fixture(input, arguments);
        assert_eq!(out.exit_code, 1, "{input} {arguments:?}");
        let error = out.failure();
        assert_eq!(
            (error.code, error.stage, error.message.as_str()),
            (ErrorCode::InvalidSignature, Stage::Cms, message),
            "{input} {arguments:?}"
        );
    };
    for ext in [
        "exe", "msi", "msp", "cab", "ps1", "ps1xml", "vbs", "navx", "msix",
    ] {
        for policy in ["all", "any"] {
            let arguments = with(&["--signatures", policy]);
            rejects(
                &format!("cms-018-two-digest-algorithms.{ext}"),
                &arguments,
                listed,
            );
            rejects(
                &format!("cms-018-signer-digest-differs.{ext}"),
                &arguments,
                content,
            );
        }
    }
    for policy in ["all", "any"] {
        rejects(
            "cms-018-two-digest-algorithms.msixbundle",
            &with(&["--signatures", policy]),
            listed,
        );
    }
    rejects("cms-018-repeated-digest-algorithm.exe", &trusted, listed);
    // Absent and NULL parameters are one algorithm.
    let out = run_fixture("cms-018-digest-algorithm-without-parameters.exe", &trusted);
    assert_eq!(out.exit_code, 0);
    assert_eq!(out.success().signatures.len(), 1);
    rejects(
        "cms-018-sha1-content-sha256-signer.exe",
        &with(&["--allow-sha1"]),
        content,
    );
    let error = run_fixture("cms-018-sha1-content-sha256-signer.exe", &trusted);
    assert_eq!(
        (error.failure().code, error.failure().stage),
        (ErrorCode::WeakAlgorithm, Stage::ImageDigest)
    );
    let nested = "cms-018-nested-two-digest-algorithms.exe";
    rejects(nested, &with(&["--signatures", "all"]), listed);
    let any = run_fixture(nested, &with(&["--signatures", "any"]));
    assert_eq!(any.exit_code, 0);
    let verified = any.success();
    assert_eq!(verified.signatures.len(), 1);
    assert_eq!(verified.signatures[0].nested_depth, 0);
    let outcome = &verified.signature_outcomes[1];
    assert_eq!((outcome.nested_depth, outcome.verified), (1, false));
    let error = outcome.error.as_ref().unwrap();
    assert_eq!(
        (error.code, error.stage, error.message.as_str()),
        (ErrorCode::InvalidSignature, Stage::Cms, listed)
    );
    for (input, algorithm, arguments) in [
        ("good-cab-sha384.cab", "sha384", &trusted[..]),
        ("good-cab-sha512.cab", "sha512", &trusted[..]),
        ("legacy-cab-sha1.cab", "sha1", &with(&["--allow-sha1"])[..]),
        ("msi-good-sha384.msi", "sha384", &trusted[..]),
        ("good-appx-sha512.msix", "sha512", &trusted[..]),
        ("good-wsh-sha1.vbs", "sha1", &with(&["--allow-sha1"])[..]),
        (
            "policy-sha1-primary-sha256-nested.exe",
            "sha1",
            &with(&["--allow-sha1"])[..],
        ),
    ] {
        let out = run_fixture(input, arguments);
        assert_eq!(out.exit_code, 0, "{input}");
        assert_eq!(
            out.json["results"][0]["signatures"][0]["digest_algorithm"], algorithm,
            "{input}"
        );
    }
}
