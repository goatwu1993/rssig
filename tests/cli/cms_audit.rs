use super::support::*;

/// CMS-015: an envelope defect (the SignedData version) is `malformed_cms`, a
/// SignerInfo defect (its version, a value set out of order, CMS-002's
/// parameters) `invalid_signature`.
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

/// CMS-008: a signed list is verified in the order received, in every signer
/// rssig verifies; one put in another order after signing fails there.
#[test]
fn signed_attributes_are_accepted_in_the_order_received() {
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
        "good-cms-attribute-order.exe",
        "good-rfc3161-token-attribute-order.exe",
        "good-countersignature-attribute-order.exe",
        "good-rdp-attribute-order.rdp",
    ] {
        let out = run_fixture(file, &args);
        assert_eq!(out.exit_code, 0, "{file}: {}", out.json);
    }
    for (file, code, stage) in [
        (
            "bad-cms-attribute-order-changed.exe",
            "invalid_signature",
            "cms",
        ),
        (
            "bad-rfc3161-token-attribute-order-changed.exe",
            "invalid_timestamp",
            "timestamp",
        ),
        (
            "bad-countersignature-attribute-order-changed.exe",
            "invalid_timestamp",
            "timestamp",
        ),
        (
            "bad-rdp-attribute-order-changed.rdp",
            "invalid_signature",
            "cms",
        ),
    ] {
        let out = run_fixture(file, &args);
        assert_eq!(out.exit_code, 1, "{file}");
        let error = &out.json["results"][0]["error"];
        assert_eq!(error["code"], code, "{file}: {error}");
        assert_eq!(error["stage"], stage, "{file}: {error}");
        // The signature is what fails, not a rule on the list's order.
        let detail = error["detail"].as_str().unwrap();
        assert!(!detail.contains("order"), "{file}: {detail}");
    }
}

/// CMS-009: a repeated single-instance attribute and an empty value set fail,
/// a repeated unknown one passes. CMS-015: the code of each is
/// `invalid_signature`.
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
fn an_attribute_sits_only_where_rfc_5652_allows_it() {
    // CMS-019: contentType, messageDigest and signingTime only among the
    // signed attributes, a countersignature only among the unsigned ones, in
    // every SignerInfo rssig verifies: primary, nested and RDP signers (with
    // or without signed attributes), and timestamp signers, which fail as
    // their timestamp does.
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
    for (file, code, stage, detail) in [
        (
            "bad-cms-unsigned-content-type.exe",
            "invalid_signature",
            "cms",
            "contentType must be a signed attribute",
        ),
        (
            "bad-cms-unsigned-message-digest.exe",
            "invalid_signature",
            "cms",
            "messageDigest must be a signed attribute",
        ),
        (
            "bad-cms-unsigned-signing-time.exe",
            "invalid_signature",
            "cms",
            "signingTime must be a signed attribute",
        ),
        (
            "bad-cms-signed-countersignature.exe",
            "invalid_signature",
            "cms",
            "countersignature must be an unsigned attribute",
        ),
        (
            "bad-rdp-attributes-unsigned-signing-time.rdp",
            "invalid_signature",
            "cms",
            "signingTime must be a signed attribute",
        ),
        (
            "bad-rdp-bare-unsigned-signing-time.rdp",
            "invalid_signature",
            "cms",
            "signingTime must be a signed attribute",
        ),
        (
            "bad-countersignature-unsigned-signing-time.exe",
            "invalid_timestamp",
            "timestamp",
            "signingTime must be a signed attribute",
        ),
        (
            "bad-rfc3161-token-signed-countersignature.exe",
            "invalid_timestamp",
            "timestamp",
            "countersignature must be an unsigned attribute",
        ),
        (
            "bad-rfc3161-token-unsigned-signing-time.exe",
            "invalid_timestamp",
            "timestamp",
            "signingTime must be a signed attribute",
        ),
    ] {
        let out = run_fixture(file, &args);
        assert_eq!(out.exit_code, 1, "{file}: {}", out.json);
        let error = &out.json["results"][0]["error"];
        assert_eq!(error["code"], code, "{file}: {error}");
        assert_eq!(error["stage"], stage, "{file}: {error}");
        assert!(
            error["detail"].as_str().unwrap().contains(detail),
            "{file}: {error}"
        );
    }
    // The misplaced attribute fails its own signature only: under `any` the
    // nested signature beside it still verifies (POLICY-001).
    let file = "bad-cms-unsigned-content-type-beside-nested.exe";
    let mut any = args.to_vec();
    any.extend(["--signatures", "any"]);
    let out = run_fixture(file, &any);
    assert_eq!(out.exit_code, 0, "{}", out.json);
    let outcomes = &out.json["results"][0]["signatures"];
    assert_eq!(outcomes[0]["verified"], false, "{outcomes}");
    assert_eq!(outcomes[0]["error"]["code"], "invalid_signature");
    assert!(
        outcomes[0]["error"]["detail"]
            .as_str()
            .unwrap()
            .contains("contentType must be a signed attribute"),
        "{outcomes}"
    );
    assert_eq!(outcomes[1]["nested_depth"], 1, "{outcomes}");
    assert_eq!(outcomes[1]["verified"], true, "{outcomes}");
    let mut all = args.to_vec();
    all.extend(["--signatures", "all"]);
    let out = run_fixture(file, &all);
    assert_eq!(out.exit_code, 1, "{}", out.json);
    let error = &out.json["results"][0]["error"];
    assert_eq!(error["code"], "invalid_signature", "{error}");
    assert!(
        error["detail"]
            .as_str()
            .unwrap()
            .contains("contentType must be a signed attribute"),
        "{error}"
    );
    // The same in a nested signature: `all` fails the file, and under `any`
    // the primary beside it passes it.
    let file = "bad-cms-nested-unsigned-signing-time.exe";
    let out = run_fixture(file, &all);
    assert_eq!(out.exit_code, 1, "{}", out.json);
    let error = &out.json["results"][0]["error"];
    assert_eq!(error["code"], "invalid_signature", "{error}");
    assert_eq!(error["stage"], "cms", "{error}");
    assert!(
        error["detail"]
            .as_str()
            .unwrap()
            .contains("signingTime must be a signed attribute"),
        "{error}"
    );
    let out = run_fixture(file, &any);
    assert_eq!(out.exit_code, 0, "{}", out.json);
    let outcomes = &out.json["results"][0]["signatures"];
    assert_eq!(outcomes[0]["verified"], true, "{outcomes}");
    assert_eq!(outcomes[1]["nested_depth"], 1, "{outcomes}");
    assert_eq!(outcomes[1]["error"]["code"], "invalid_signature");
    assert!(
        outcomes[1]["error"]["detail"]
            .as_str()
            .unwrap()
            .contains("signingTime must be a signed attribute"),
        "{outcomes}"
    );
}

#[test]
fn a_guarded_attribute_is_signed_once_and_names_the_signers_algorithms() {
    // CMS-023: an ESS signing-certificate or receipt-request attribute or a
    // cmsAlgorithmProtect, in every SignerInfo rssig verifies; a timestamp's
    // signer fails as its timestamp does.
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
        "good-cms-ess-attributes.exe",
        "good-cms-algorithm-protect-parameters.exe",
    ] {
        let out = run_fixture(file, &args);
        assert_eq!(out.exit_code, 0, "{file}: {}", out.json);
    }
    for (file, code, stage, detail) in [
        (
            "bad-cms-unsigned-signing-certificate.exe",
            "invalid_signature",
            "cms",
            "signingCertificate must be a signed attribute",
        ),
        (
            "bad-cms-duplicate-signing-certificate-v2.exe",
            "invalid_signature",
            "cms",
            "signingCertificateV2 must occur once",
        ),
        (
            "bad-cms-receipt-request-two-values.exe",
            "invalid_signature",
            "cms",
            "receiptRequest must have one value",
        ),
        (
            "bad-cms-algorithm-protect-digest.exe",
            "invalid_signature",
            "cms",
            "cmsAlgorithmProtect names another digest algorithm",
        ),
        (
            "bad-cms-algorithm-protect-signature.exe",
            "invalid_signature",
            "cms",
            "cmsAlgorithmProtect names another signature algorithm",
        ),
        (
            "bad-cms-algorithm-protect-mac.exe",
            "invalid_signature",
            "cms",
            "cmsAlgorithmProtect is malformed",
        ),
        (
            "bad-cms-algorithm-protect-digest-beside-nested.exe",
            "invalid_signature",
            "cms",
            "cmsAlgorithmProtect names another digest algorithm",
        ),
        (
            "bad-cms-nested-algorithm-protect-digest.exe",
            "invalid_signature",
            "cms",
            "cmsAlgorithmProtect names another digest algorithm",
        ),
        (
            "bad-rfc3161-token-algorithm-protect-digest.exe",
            "invalid_timestamp",
            "timestamp",
            "cmsAlgorithmProtect names another digest algorithm",
        ),
        (
            "bad-countersignature-unsigned-signing-certificate.exe",
            "invalid_timestamp",
            "timestamp",
            "signingCertificate must be a signed attribute",
        ),
        (
            "bad-rdp-countersignature-algorithm-protect-digest.rdp",
            "invalid_timestamp",
            "timestamp",
            "cmsAlgorithmProtect names another digest algorithm",
        ),
        (
            "bad-rdp-unsigned-signing-certificate.rdp",
            "invalid_signature",
            "cms",
            "signingCertificate must be a signed attribute",
        ),
    ] {
        let out = run_fixture(file, &args);
        assert_eq!(out.exit_code, 1, "{file}: {}", out.json);
        let error = &out.json["results"][0]["error"];
        assert_eq!(error["code"], code, "{file}: {error}");
        assert_eq!(error["stage"], stage, "{file}: {error}");
        assert!(
            error["detail"].as_str().unwrap().contains(detail),
            "{file}: {error}"
        );
    }
    // The signature that carries it fails alone: under `any` the one beside
    // it still passes the file (POLICY-001).
    let mut any = args.to_vec();
    any.extend(["--signatures", "any"]);
    for (file, failed) in [
        ("bad-cms-algorithm-protect-digest-beside-nested.exe", 0),
        ("bad-cms-nested-algorithm-protect-digest.exe", 1),
    ] {
        let out = run_fixture(file, &any);
        assert_eq!(out.exit_code, 0, "{file}: {}", out.json);
        let outcomes = &out.json["results"][0]["signatures"];
        assert_eq!(outcomes[failed]["error"]["code"], "invalid_signature");
        assert_eq!(outcomes[1 - failed]["verified"], true, "{outcomes}");
    }
}

#[test]
fn legacy_countersignature_content_type() {
    // CMS-006 and POLICY-006: a countersignature must omit contentType unless
    // `--allow-countersignature-content-type` lets a legacy Authenticode one
    // carry id-data (Microsoft's legacy timestamps do); any other value, and
    // id-data in an RDP countersignature or an RFC 3161 token, fails even
    // with it; a countersignature's failure names why (CMS-026). CMS-009: a
    // second value or a second attribute fails.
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
            result["policy"]["allow_countersignature_content_type"], flag,
            "{file}"
        );
        let signature = &result["signatures"][0];
        assert_eq!(
            signature["timestamp"]["kind"], "pkcs9_countersignature",
            "{file}"
        );
        assert_eq!(
            signature["timestamp"]["signing_time"], 1_800_000_000u64,
            "{file}"
        );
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
    const FORM: &str =
        "countersignature signingTime must be a UTCTime before 2050 and have no fraction";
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
        let verification = &out.json["results"][0]["signatures"][0]["timestamp"];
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
        // TSA-005: a Time in a form RFC 5652 section 11.3 forbids. A trusted
        // run, at the time the file states.
        (
            "bad-countersignature-signing-time-generalizedtime.exe",
            false,
            Some(FORM),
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

    // The two sides of 2050, where the form changes, on the encoding alone
    // (integrity-only): 2049-12-31T23:59:59Z and the second after it.
    let last_utc_time = 2_524_607_999u64;
    let year_2050 = last_utc_time + 1;
    let now = (year_2050 + 1).to_string();
    let args = ["verify", "--integrity-only", "--time", &now];
    for (file, time) in [
        (
            "good-countersignature-signing-time-2049-utctime.exe",
            last_utc_time,
        ),
        (
            "good-countersignature-signing-time-2050-generalizedtime.exe",
            year_2050,
        ),
    ] {
        let out = run_fixture(file, &args);
        assert_eq!(out.exit_code, 0, "{file}: {}", out.json);
        let verification = &out.json["results"][0]["signatures"][0]["timestamp"];
        assert_eq!(verification["signing_time"], time, "{file}");
        assert!(verification.get("fractional_seconds").is_none(), "{file}");
    }
    for file in [
        "bad-countersignature-signing-time-2049-generalizedtime.exe",
        "bad-countersignature-signing-time-2050-fraction.exe",
    ] {
        let out = run_fixture(file, &args);
        assert_eq!(out.exit_code, 1, "{file}: {}", out.json);
        let error = &out.json["results"][0]["error"];
        assert_eq!(error["code"], "invalid_timestamp", "{file}: {error}");
        assert_eq!(error["stage"], "timestamp", "{file}");
        assert_eq!(error["detail"], FORM, "{file}");
    }
}

#[test]
fn another_signers_signing_time_is_not_read() {
    // TSA-005 rules a countersignature's signingTime alone: a publisher's and
    // an RFC 3161 token signer's may be a GeneralizedTime of 2027 with a
    // fraction, and no result shows it.
    for (file, timestamp) in [
        ("good-cms-signing-time-generalizedtime-fraction.exe", None),
        (
            "good-rfc3161-token-signing-time-generalizedtime-fraction.exe",
            Some(1_800_000_000u64),
        ),
    ] {
        let out = run_fixture(
            file,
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
        assert_eq!(out.exit_code, 0, "{file}: {}", out.json);
        let signature = &out.json["results"][0]["signatures"][0];
        assert_eq!(signature["verified"], true, "{file}");
        let stamped = signature.get("timestamp");
        assert_eq!(
            stamped.and_then(|stamped| stamped["signing_time"].as_u64()),
            timestamp,
            "{file}"
        );
        assert_eq!(stamped.is_some(), timestamp.is_some(), "{file}");
        if let Some(stamped) = stamped {
            assert!(stamped.get("fractional_seconds").is_none(), "{file}");
        }
    }
}

/// CMS-022, and CMS-009 for the token's signer: two values in one signingTime
/// attribute fail the signer that signed them, in every mode. A second
/// attribute is `cms_attribute_multiplicity`'s, a countersignature's second
/// value `legacy_countersignature_signing_time`'s.
#[test]
fn a_signing_time_holds_one_value_in_every_signer() {
    const DETAIL: &str = "expected single CMS attribute value";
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
    let integrity = ["verify", "--integrity-only", "--time", "1800000000"];
    let nested = "bad-cms-nested-signing-time-two-values.exe";
    for args in [&trusted[..], &integrity[..]] {
        for (file, code, stage) in [
            (
                "bad-cms-signing-time-two-values.exe",
                "invalid_signature",
                "cms",
            ),
            (nested, "invalid_signature", "cms"),
            (
                "bad-rdp-signing-time-two-values.rdp",
                "invalid_signature",
                "cms",
            ),
            (
                "bad-rfc3161-token-signing-time-two-values.exe",
                "invalid_timestamp",
                "timestamp",
            ),
        ] {
            let out = run_fixture(file, args);
            assert_eq!(out.exit_code, 1, "{file}: {}", out.json);
            let error = &out.json["results"][0]["error"];
            assert_eq!(error["code"], code, "{file}: {error}");
            assert_eq!(error["stage"], stage, "{file}: {error}");
            assert!(
                error["detail"].as_str().unwrap().contains(DETAIL),
                "{file}: {error}"
            );
        }
        // Only the signature that carries it fails (POLICY-001).
        let mut any = args.to_vec();
        any.extend(["--signatures", "any"]);
        let out = run_fixture(nested, &any);
        assert_eq!(out.exit_code, 0, "{}", out.json);
        let signatures = &out.json["results"][0]["signatures"];
        assert_eq!(signatures[0]["verified"], true, "{signatures}");
        assert_eq!(signatures[1]["error"]["code"], "invalid_signature");
        assert!(
            signatures[1]["error"]["detail"]
                .as_str()
                .unwrap()
                .contains(DETAIL),
            "{signatures}"
        );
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
    let answer = any.success();
    let verified: Vec<_> = answer.signatures.iter().filter(|s| s.verified).collect();
    assert_eq!(verified.len(), 1);
    assert_eq!(verified[0].nested_depth, 0);
    let outcome = &answer.signatures[1];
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

/// ALG-001: an Authenticode signer that digests with SHA-1 over a SHA-256
/// content digest breaks CMS-018 whatever the opt-in, so without it the file
/// is `invalid_signature` at `cms`, not `weak_algorithm`, and the message does
/// not advise the opt-in. With it this fixture, whose signature verifies,
/// fails by CMS-018, with the same code and stage.
#[test]
fn a_sha1_signer_over_a_sha256_content_digest_is_not_told_to_opt_in() {
    use rssig_engine::domain::{ErrorCode, Stage};
    for arguments in [TRUSTED, ALLOW_SHA1_TRUSTED] {
        let output = run_fixture("alg-sha1-signer-over-sha256-content.exe", arguments);
        assert_eq!(output.exit_code, 1, "{arguments:?}");
        let error = output.failure();
        assert_eq!(
            (error.code, error.stage),
            (ErrorCode::InvalidSignature, Stage::Cms),
            "{arguments:?}"
        );
        assert!(!error.message.contains("--allow-sha1"), "{error:?}");
    }
}

/// CMS-010 (owner, CMS-T010): an Authenticode SignedData has version 1. Each
/// format's fixture is its good file with the SignedData version changed to
/// 3, which RFC 5652 derives for SpcIndirectDataContent, and the PE ones
/// also to 4 and 5 beside the CertificateChoices RFC 5652 derives them from.
/// Each is `malformed_cms` at `cms`, a primary (a package's, a bundle's or a
/// bundle member's) failing the file under both policies with no outcomes;
/// nested, it is that signature's own failure, which `any` sets aside.
#[test]
fn an_authenticode_signed_data_has_version_1() {
    use rssig_engine::domain::{ErrorCode, Stage};
    use rssig_engine::parse;
    let read = |input: &str| {
        std::fs::read(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/fixtures")
                .join(input),
        )
        .unwrap()
    };
    // The version of the SignedData `cms`, without the zero padding a format
    // aligns it with.
    let version = |cms: &[u8]| {
        let (header, length) = match cms[1] {
            n @ 0..=0x7f => (2, usize::from(n)),
            n => {
                let octets = usize::from(n & 0x7f);
                let length = cms[2..2 + octets]
                    .iter()
                    .fold(0, |length, &octet| length << 8 | usize::from(octet));
                (2 + octets, length)
            }
        };
        parse::SignedData::parse(&cms[..header + length])
            .unwrap()
            .version_der()
            .to_vec()
    };
    let signature_version = |input: &str| -> Vec<u8> {
        let bytes = read(input);
        match input.rsplit('.').next().unwrap() {
            "exe" => version(parse::Pe::parse(&bytes).unwrap().signature().unwrap()),
            "msi" | "msp" => version(parse::Msi::parse(&bytes).unwrap().signature()),
            "cab" => version(parse::Cab::parse(&bytes).unwrap().signature()),
            "ps1" => version(parse::Powershell::parse(&bytes).unwrap().signature()),
            "ps1xml" => version(parse::Powershell::parse_xml(&bytes).unwrap().signature()),
            "vbs" => version(
                parse::Wsh::parse(&bytes, parse::WshKind::VbScript)
                    .unwrap()
                    .signature(),
            ),
            "navx" => version(parse::Navx::parse(&bytes).unwrap().signature()),
            "msix" | "msixbundle" => {
                let appx = parse::Appx::parse(&bytes).unwrap();
                let cms = appx.signature();
                version(cms.strip_prefix(b"PKCX").unwrap_or(cms))
            }
            other => panic!("no parser for {other}"),
        }
    };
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
    let any = [&trusted[..], &["--signatures", "any"]].concat();
    for (input, expected) in [
        ("cms-010-signeddata-v3.exe", 3),
        ("cms-010-signeddata-v3.msi", 3),
        ("cms-010-signeddata-v3.msp", 3),
        ("cms-010-signeddata-v3.cab", 3),
        ("cms-010-signeddata-v3.ps1", 3),
        ("cms-010-signeddata-v3.ps1xml", 3),
        ("cms-010-signeddata-v3.vbs", 3),
        ("cms-010-signeddata-v3.navx", 3),
        ("cms-010-signeddata-v3.msix", 3),
        ("cms-010-signeddata-v4.exe", 4),
        ("cms-010-signeddata-v5.exe", 5),
    ] {
        assert_eq!(signature_version(input), [2, 1, expected], "{input}");
        for arguments in [&trusted[..], &any[..]] {
            let output = run_fixture(input, arguments);
            assert_eq!(output.exit_code, 1, "{input}");
            let error = output.failure();
            assert_eq!(
                (error.code, error.stage),
                (ErrorCode::MalformedCms, Stage::Cms),
                "{input}"
            );
            assert!(error.details().is_empty(), "{input}: {:?}", error.details());
            assert!(output.rejected().signatures.is_none(), "{input}");
        }
    }
    // An MSIX bundle's own signature, and its member's (named in
    // `details.bundle_package`, the bundle's detail, not one of this rule's).
    let member_version = |input: &str| {
        let bytes = read(input);
        let bundle = parse::Appx::parse(&bytes).unwrap();
        let member = bundle.bundle_packages().unwrap()[0].bytes.to_vec();
        let appx = parse::Appx::parse(&member).unwrap();
        let cms = appx.signature();
        version(cms.strip_prefix(b"PKCX").unwrap_or(cms))
    };
    for (input, own, member, details) in [
        (
            "cms-010-bundle-signeddata-v3.msixbundle",
            3,
            1,
            serde_json::json!({}),
        ),
        (
            "cms-010-bundle-member-signeddata-v3.msixbundle",
            1,
            3,
            serde_json::json!({"bundle_package": "neutral.appx"}),
        ),
    ] {
        assert_eq!(signature_version(input), [2, 1, own], "{input}");
        assert_eq!(member_version(input), [2, 1, member], "{input}");
        for arguments in [&trusted[..], &any[..]] {
            let output = run_fixture(input, arguments);
            assert_eq!(output.exit_code, 1, "{input}");
            let error = output.failure();
            assert_eq!(
                (error.code, error.stage),
                (ErrorCode::MalformedCms, Stage::Cms),
                "{input}"
            );
            assert_eq!(serde_json::json!(error.details()), details, "{input}");
            assert!(output.rejected().signatures.is_none(), "{input}");
        }
    }
    // Nested: the primary is version 1 and verifies; the nested signature's
    // failure is not fatal, so `all` reports both outcomes and `any` sets
    // the nested one aside.
    let expected = [(0, None), (1, Some((ErrorCode::MalformedCms, Stage::Cms)))];
    for input in [
        "cms-010-nested-signeddata-v3.exe",
        "cms-010-nested-signeddata-v3.msix",
    ] {
        assert_eq!(signature_version(input), [2, 1, 1], "{input}");
        let output = run_fixture(input, &trusted);
        let error = output.failure();
        assert_eq!(
            (error.code, error.stage),
            (ErrorCode::MalformedCms, Stage::Cms),
            "{input}"
        );
        assert!(error.details().is_empty(), "{input}");
        assert_eq!(
            output.rejected().policy.as_ref().unwrap().signatures,
            rssig_engine::SignaturePolicy::All,
            "{input}"
        );
        let outcomes: Vec<_> = output
            .rejected()
            .signatures
            .as_ref()
            .unwrap()
            .iter()
            .map(|o| (o.nested_depth, o.error.as_ref().map(|e| (e.code, e.stage))))
            .collect();
        assert_eq!(outcomes, expected, "{input}");
        let output = run_fixture(input, &any);
        expect_success(&output);
        let result = output.success();
        let verified = result.signatures.iter().filter(|s| s.verified);
        assert_eq!(verified.count(), 1, "{input}");
        let outcomes: Vec<_> = result
            .signatures
            .iter()
            .map(|o| (o.nested_depth, o.error.as_ref().map(|e| (e.code, e.stage))))
            .collect();
        assert_eq!(outcomes, expected, "{input}");
    }
}

/// CMS-020: a nested-signature or timestamp attribute is read only among the
/// unsigned attributes.
#[test]
fn an_attribute_read_only_when_unsigned_is_ignored_when_signed() {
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
    // One signature each, so no nested signature was read, and the timestamp
    // is the unsigned one or none.
    for (file, timestamp) in [
        ("good-cms-signed-nested.exe", None),
        ("good-cms-signed-nested-beside-unsigned.exe", None),
        ("good-cms-signed-timestamps.exe", None),
        ("good-rdp-attributes-signed-nested.rdp", None),
        (
            "good-rdp-attributes-signed-nested-beside-unsigned.rdp",
            None,
        ),
        ("good-rfc3161-signed-timestamp.exe", Some("rfc3161")),
        ("good-rfc3161-token-signed-attributes.exe", Some("rfc3161")),
        (
            "good-countersignature-signed-attributes.exe",
            Some("pkcs9_countersignature"),
        ),
    ] {
        let out = run_fixture(file, &args);
        assert_eq!(out.exit_code, 0, "{file}: {}", out.json);
        let signatures = out.json["results"][0]["signatures"].as_array().unwrap();
        assert_eq!(signatures.len(), 1, "{file}: {}", out.json);
        assert_eq!(
            signatures[0]["timestamp"]["kind"].as_str(),
            timestamp,
            "{file}: {}",
            out.json
        );
    }
    // Under `any` a nested signature among the signed attributes of a failed
    // signature rescues nothing.
    let mut any = args.to_vec();
    any.extend(["--signatures", "any"]);
    for file in [
        "bad-cms-signed-nested-beside-failure.exe",
        "bad-cms-signed-nested-beside-failure-and-unsigned.exe",
    ] {
        let out = run_fixture(file, &any);
        assert_eq!(out.exit_code, 1, "{file}: {}", out.json);
        let result = &out.json["results"][0];
        assert_eq!(
            result["error"]["code"], "content_digest_mismatch",
            "{file}: {result}"
        );
        let outcomes = result["signatures"].as_array().unwrap();
        assert_eq!(outcomes.len(), 1, "{file}: {result}");
    }
}
