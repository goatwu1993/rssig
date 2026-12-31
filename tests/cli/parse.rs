//! The parse command reports untrusted structure, independently of verification policy.
use rssig::cli;
use rssig_engine::{
    VerifyOptions,
    domain::ErrorCode,
    parse::{Pe, SignedData, SignerInfo},
};
use serde_json::Value;
use std::{
    ffi::OsString,
    path::{Path, PathBuf},
};

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}
fn invoke(files: &[&str], flags: &[&str]) -> (u8, Value) {
    let mut argv: Vec<OsString> = ["rssig", "parse"]
        .into_iter()
        .chain(flags.iter().copied())
        .map(Into::into)
        .collect();
    argv.extend(files.iter().map(|name| fixture(name).into_os_string()));
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let exit = cli::run_with_writers(argv, &mut stdout, &mut stderr).unwrap();
    assert!(stderr.is_empty(), "{}", String::from_utf8_lossy(&stderr));
    (
        exit,
        serde_json::from_slice(&stdout).expect("exactly one JSON document"),
    )
}
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn parse_pe_reports_metadata_without_verifying_tampered_images_or_signatures() {
    for (name, error) in [
        ("good-pe64.exe", None),
        ("bad-image-digest.exe", Some(ErrorCode::ImageDigestMismatch)),
        ("bad-cms-signature.exe", Some(ErrorCode::InvalidSignature)),
    ] {
        let (exit, json) = invoke(&[name], &["--include", "der"]);
        assert_eq!(exit, 0);
        assert_eq!(json["command"], "parse");
        assert_eq!(json["ok"], true);
        let result = &json["results"][0];
        assert_eq!(result["file"], fixture(name).to_str().unwrap());
        assert_eq!(result["format"], "pe");
        assert_eq!(result["verification_performed"], false);
        assert_eq!(result["signatures"].as_array().unwrap().len(), 1);
        let cms = &result["signatures"][0];
        assert_eq!(cms["version"], 1);
        assert_eq!(cms["detached"], false);
        assert_eq!(cms["content_type"], "1.3.6.1.4.1.311.2.1.4");
        assert_eq!(
            cms["digest_algorithms"],
            serde_json::json!([{"oid":"2.16.840.1.101.3.4.2.1", "parameters_der":"0500"}])
        );
        assert_eq!(cms["revocation_choices"], serde_json::json!([]));
        assert_eq!(cms["certificate_choices"].as_array().unwrap().len(), 2);
        assert_eq!(
            cms["certificate_choices"][0]["certificate"]["subject"]["common_names"],
            serde_json::json!(["rssig test publisher"])
        );
        for key in [
            "verified",
            "signer",
            "path",
            "time",
            "timestamp",
            "digests",
            "warnings",
        ] {
            assert!(cms.get(key).is_none(), "parse must not manufacture {key}");
        }
        for key in ["policy", "warnings"] {
            assert!(
                result.get(key).is_none(),
                "parse must not manufacture {key}"
            );
        }
        let bytes = std::fs::read(fixture(name)).unwrap();
        let pe = Pe::parse(&bytes).unwrap();
        let parsed = SignedData::parse(pe.signature().unwrap()).unwrap();
        assert_eq!(cms["content_der"], hex(parsed.content_der().unwrap()));
        assert_eq!(
            cms["inspection"]["signers"]
                .as_array()
                .unwrap()
                .iter()
                .map(|signer| signer["der"].as_str().unwrap())
                .collect::<Vec<_>>(),
            parsed
                .signer_infos()
                .iter()
                .copied()
                .map(hex)
                .collect::<Vec<_>>()
        );
        for (reported, certificate) in cms["certificate_choices"]
            .as_array()
            .unwrap()
            .iter()
            .zip(parsed.certificate_choices())
        {
            assert_eq!(reported["der"], hex(certificate.as_der()));
            assert_eq!(reported["tag"], certificate.tag());
        }
        let options = VerifyOptions {
            trust: None,
            check_revocation: false,
            allow_sha1: false,
            require_critical_tsa_eku: false,
            allow_countersignature_content_type: false,
            now: 1800000000,
            signatures: rssig_engine::domain::SignaturePolicy::All,
        };
        assert_eq!(
            rssig_engine::verify_pe(&bytes, &options)
                .err()
                .map(|e| e.error().code),
            error
        );
    }
}

#[test]
fn parse_reports_a_certificate_extension_it_cannot_decode() {
    // PATH-015: the report marks the extension; only a path judges it.
    let (exit, json) = invoke(&["bad-path-leaf-malformed-bc.exe"], &["--include", "der"]);
    assert_eq!(exit, 0, "{json}");
    let choices = json["results"][0]["signatures"][0]["certificate_choices"]
        .as_array()
        .unwrap();
    let leaf = &choices[0]["certificate"];
    assert_eq!(
        leaf["undecoded_extensions"],
        serde_json::json!([{"oid": "2.5.29.19", "reason": "malformed_extension"}])
    );
    assert!(leaf.get("basic_constraints").is_none(), "{leaf}");
    assert!(leaf["key_usage"].is_object());
    assert!(
        leaf["extensions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["oid"] == "2.5.29.19" && e["value_der_hex"] == "30020500")
    );
    assert!(
        choices[1]["certificate"]
            .get("undecoded_extensions")
            .is_none()
    );
}

#[test]
fn parse_preserves_unknown_algorithms_and_opaque_certificate_choices() {
    let (exit, json) = invoke(&["parse-unknown-digest.exe"], &[]);
    assert_eq!(exit, 0);
    assert_eq!(
        json["results"][0]["signatures"][0]["digest_algorithms"][0]["oid"],
        "2.16.840.1.101.3.4.2.127"
    );
    let good = std::fs::read(fixture("good-pe64.exe")).unwrap();
    let bad = std::fs::read(fixture("parse-unknown-digest.exe")).unwrap();
    let changes: Vec<_> = good.iter().zip(&bad).filter(|(a, b)| a != b).collect();
    assert_eq!(changes, [(&1, &127)]);
    let options = VerifyOptions {
        trust: None,
        check_revocation: false,
        allow_sha1: false,
        require_critical_tsa_eku: false,
        allow_countersignature_content_type: false,
        now: 1800000000,
        signatures: rssig_engine::domain::SignaturePolicy::All,
    };
    assert_eq!(
        rssig_engine::verify_pe(&bad, &options)
            .unwrap_err()
            .error()
            .code,
        ErrorCode::UnsupportedAlgorithm
    );
    let (exit, json) = invoke(&["good-pe-certificate-choice.exe"], &["--include", "der"]);
    assert_eq!(exit, 0);
    let choices = json["results"][0]["signatures"][0]["certificate_choices"]
        .as_array()
        .unwrap();
    assert_eq!(choices.len(), 3);
    // An opaque alternative has no `certificate` member at all; `null` would
    // also satisfy `choices[2]["certificate"] == Null`, so compare the object.
    assert_eq!(
        choices[2],
        serde_json::json!({"tag":161,
            "sha256":"7f64ea2670119afc33ead2bc9c9c9ede4fb3a5caa1740f4ed8a561fc8ad6b906",
            "der":hex(include_bytes!("../fixtures/attribute-certificate-v1.der"))})
    );
}

#[test]
fn parse_standalone_cms_matches_the_embedded_envelope_and_rejects_truncation() {
    let (exit, cms) = invoke(&["parse-attached-cms.der"], &["--format", "cms"]);
    assert_eq!(exit, 0);
    let (exit, pe) = invoke(&["good-pe64.exe"], &["--format", "pe"]);
    assert_eq!(exit, 0);
    assert_eq!(cms["results"][0]["format"], "cms");
    assert_eq!(
        cms["results"][0]["signatures"],
        pe["results"][0]["signatures"]
    );
    let bytes = std::fs::read(fixture("good-pe64.exe")).unwrap();
    assert_eq!(
        Pe::parse(&bytes).unwrap().signature().unwrap(),
        include_bytes!("../fixtures/parse-attached-cms.der")
    );
    let good = include_bytes!("../fixtures/parse-attached-cms.der");
    assert_eq!(
        &good[..good.len() - 1],
        include_bytes!("../fixtures/parse-truncated-cms.der")
    );
    let (exit, bad) = invoke(&["parse-truncated-cms.der"], &["--format", "cms"]);
    assert_eq!(exit, 1);
    assert_eq!(bad["results"][0]["error"]["code"], "malformed_cms");
    assert_eq!(bad["results"][0]["error"]["stage"], "cms");
}

/// `parse` reports a reserve-flagged CAB with no per-cabinet reserve as
/// `unsigned`, through the same `Cab::parse` as `verify`.
#[test]
fn parse_reports_a_cab_with_no_per_cabinet_reserve_as_unsigned() {
    let (exit, json) = invoke(
        &[
            "unsigned-cab-folder-reserve.cab",
            "unsigned-cab-zero-reserve-sizes.cab",
        ],
        &["--format", "cab"],
    );
    assert_eq!(exit, 1);
    let results = json["results"].as_array().unwrap();
    assert_eq!(results.len(), 2);
    for result in results {
        assert_eq!(result["error"]["code"], "unsigned");
        assert_eq!(result["error"]["stage"], "cab");
        assert_eq!(result["error"]["message"], "CAB has no signature reserve");
    }
}

#[test]
fn parse_preserves_each_file_result_and_primary_problem() {
    let (exit, json) = invoke(
        &[
            "good-pe64.exe",
            "bad-truncated.exe",
            "missing-parse-input.exe",
            "unsigned.exe",
        ],
        &[],
    );
    assert_eq!(exit, 1);
    assert_eq!(json["ok"], false);
    assert_eq!(json["results"].as_array().unwrap().len(), 4);
    assert_eq!(json["results"][0]["ok"], true);
    for (i, code, stage) in [
        (1, "invalid_pe", "pe"),
        (2, "read_failed", "input"),
        (3, "unsigned", "pe"),
    ] {
        assert_eq!(json["results"][i]["error"]["code"], code);
        assert_eq!(json["results"][i]["error"]["stage"], stage);
    }
    assert_eq!(json["type"], json["results"][1]["error"]["type"]);
}

#[test]
fn parse_rejects_verification_flags_and_unknown_formats_as_plain_usage_errors() {
    for flag in [
        "--roots",
        "--crl",
        "--time",
        "--no-system-roots",
        "--no-revocation",
        "--integrity-only",
        "--allow-sha1",
        "--recursive",
    ] {
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let exit =
            cli::run_with_writers(["rssig", "parse", flag, "unused"], &mut stdout, &mut stderr)
                .unwrap();
        assert_eq!(exit, 2);
        assert!(stdout.is_empty());
        assert!(
            String::from_utf8(stderr)
                .unwrap()
                .contains("unexpected argument")
        );
    }
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let exit = cli::run_with_writers(
        ["rssig", "parse", "--format", "msi", "unused"],
        &mut stdout,
        &mut stderr,
    )
    .unwrap();
    assert_eq!(exit, 2);
    assert!(stdout.is_empty());
    assert!(String::from_utf8(stderr).unwrap().contains("invalid value"));
}

#[test]
fn parse_results_roundtrip_through_public_domain_types() {
    let (_, json) = invoke(
        &["good-pe-certificate-choice.exe", "bad-truncated.exe"],
        &[],
    );
    let report: rssig_engine::domain::CommandReport<rssig_engine::domain::ParseFileResult> =
        serde_json::from_value(json.clone()).unwrap();
    match &report.results[0] {
        rssig_engine::domain::ParseFileResult::Success(success) => {
            assert!(!success.parse.verification_performed);
            assert!(
                success.parse.signatures[0].certificate_choices[2]
                    .certificate
                    .is_none()
            );
        }
        _ => panic!("expected inspection metadata"),
    }
    match &report.results[1] {
        rssig_engine::domain::ParseFileResult::Failure(failure) => {
            assert_eq!(failure.error.code, ErrorCode::InvalidPe)
        }
        _ => panic!("expected typed parse error"),
    }
    assert_eq!(serde_json::to_value(report).unwrap(), json);
}

#[test]
fn parse_returns_writer_failures_without_panicking() {
    struct Broken;
    impl std::io::Write for Broken {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(std::io::Error::from(std::io::ErrorKind::BrokenPipe))
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let args = [
        OsString::from("rssig"),
        "parse".into(),
        fixture("good-pe64.exe").into_os_string(),
    ];
    assert_eq!(
        cli::run(args, Broken).unwrap_err().kind(),
        std::io::ErrorKind::BrokenPipe
    );
}

#[test]
fn parse_rejects_maximum_pe_header_offset_with_a_typed_error() {
    let (exit, json) = invoke(&["bad-pe-header-offset.exe"], &[]);
    assert_eq!(exit, 1);
    let error = &json["results"][0]["error"];
    assert_eq!(error["code"], "invalid_pe");
    assert_eq!(error["stage"], "pe");
    assert_eq!(error["message"], "invalid PE signature");
    assert_eq!(error["causes"], serde_json::json!(["invalid PE signature"]));
    let bytes = include_bytes!("../fixtures/bad-pe-header-offset.exe");
    let mut original = include_bytes!("../fixtures/good-pe64.exe").to_vec();
    original[0x3c..0x40].copy_from_slice(&u32::MAX.to_le_bytes());
    assert_eq!(bytes.as_slice(), original);

    let mut stdout = Vec::new();
    let path = fixture("bad-pe-header-offset.exe");
    let exit = cli::run(
        [
            "rssig",
            "verify",
            "--integrity-only",
            "--time",
            "1800000000",
            path.to_str().unwrap(),
        ],
        &mut stdout,
    )
    .unwrap();
    assert_eq!(exit, 1);
    let verified: Value = serde_json::from_slice(&stdout).unwrap();
    assert_eq!(verified["results"][0]["error"], *error);
}

#[test]
fn parse_rejects_forbidden_der_end_of_contents() {
    let (exit, json) = invoke(&["bad-cms-eoc-parameter.der"], &["--format", "cms"]);
    assert_eq!(exit, 1);
    assert_eq!(json["results"][0]["error"]["code"], "malformed_cms");
    assert_eq!(json["results"][0]["error"]["stage"], "cms");
}

#[test]
fn parse_cms_decodes_signer_bodies_and_rejects_malformed_signature_tags() {
    let (exit, json) = invoke(&["parse-signer-views.der"], &["--format", "cms"]);
    assert_eq!(exit, 0);
    assert_eq!(json["results"][0]["verification_performed"], false);
    let cms = &json["results"][0]["signatures"][0];
    assert_eq!(cms["content_type"], "1.2.3.7");
    assert_eq!(cms["inspection"]["signers"].as_array().unwrap().len(), 2);
    // INSPECT-004: the unknown attributes make no child.
    for signer in cms["inspection"]["signers"].as_array().unwrap() {
        assert_eq!(signer["children"], serde_json::json!([]));
    }
    let report: rssig_engine::domain::ParsedCmsReport =
        serde_json::from_value(cms.clone()).unwrap();
    assert_eq!(report.inspection.signers.len(), 2);
    let mut missing_inspection = cms.clone();
    missing_inspection
        .as_object_mut()
        .unwrap()
        .remove("inspection");
    assert!(
        serde_json::from_value::<rssig_engine::domain::ParsedCmsReport>(missing_inspection)
            .is_err()
    );
    let _: rssig_engine::domain::CommandReport<rssig_engine::domain::ParseFileResult> =
        serde_json::from_value(json).unwrap();
    let (exit, json) = invoke(
        &["parse-signer-bad-signature-tag.der"],
        &["--format", "cms"],
    );
    assert_eq!(exit, 1);
    assert_eq!(json["results"][0]["error"]["code"], "malformed_cms");
    assert_eq!(json["results"][0]["error"]["stage"], "cms");
}

#[test]
fn verification_preserves_long_unknown_attribute_oids_and_rejects_bad_encoding() {
    use super::support::{TRUSTED, expect_failure, expect_success, run_fixture};
    expect_success(&run_fixture("good-long-attribute-oid.exe", TRUSTED));
    expect_failure(
        &run_fixture("bad-long-attribute-oid.exe", TRUSTED),
        1,
        "invalid_signature",
        "Invalid signature",
        Some("cms"),
        Some("invalid CMS attribute OID"),
    );
}

#[test]
fn recursive_parse_reports_unverified_nested_signatures_and_timestamp_times() {
    for (name, kind) in [
        ("parse-rfc3161.der", "rfc3161"),
        ("parse-countersignature.der", "pkcs9_countersignature"),
        ("parse-nested.der", "nested"),
    ] {
        let (exit, json) = invoke(&[name], &["--format", "cms"]);
        assert_eq!(exit, 0);
        let result = &json["results"][0];
        assert_eq!(result["verification_performed"], false);
        let child = &result["signatures"][0]["inspection"]["signers"][0]["children"][0];
        assert_eq!(child["kind"], kind);
        if kind != "nested" {
            assert!(child["parsed_time"]["unix_seconds"].is_u64());
            assert!(child.get("signing_time").is_none());
        }
        let report: rssig_engine::domain::CommandReport<rssig_engine::domain::ParseFileResult> =
            serde_json::from_value(json.clone()).unwrap();
        assert_eq!(serde_json::to_value(report).unwrap(), json);
    }
    let (exit, json) = invoke(&["parse-rfc3161-bad-time.der"], &["--format", "cms"]);
    assert_eq!(exit, 1);
    assert_eq!(json["results"][0]["error"]["code"], "malformed_cms");
}

/// INSPECT-005: a signer's children are the values of its recognized unsigned
/// attributes, in the file's order, each with the value's own DER.
#[test]
fn parse_reports_children_in_the_files_order_with_their_der() {
    for (name, kinds) in [
        ("tsa-mixed.exe", ["rfc3161", "pkcs9_countersignature"]),
        (
            "tsa-mixed-reverse.exe",
            ["pkcs9_countersignature", "rfc3161"],
        ),
    ] {
        let bytes = std::fs::read(fixture(name)).unwrap();
        let cms = SignedData::parse(Pe::parse(&bytes).unwrap().signature().unwrap()).unwrap();
        let signer = SignerInfo::parse(cms.signer_infos()[0]).unwrap();
        let values: Vec<String> = signer
            .unsigned_attributes()
            .unwrap()
            .attributes()
            .iter()
            .flat_map(|attribute| attribute.values())
            .map(|value| hex(value.as_der()))
            .collect();
        let (exit, json) = invoke(&[name], &["--include", "der"]);
        assert_eq!(exit, 0);
        let children = json["results"][0]["signatures"][0]["inspection"]["signers"][0]["children"]
            .as_array()
            .unwrap();
        assert_eq!(children.len(), 2);
        for (child, (kind, value)) in children.iter().zip(kinds.iter().zip(&values)) {
            assert_eq!(child["kind"], *kind);
            // A countersignature's value is its countersigner's SignerInfo.
            let (at, other) = match *kind {
                "rfc3161" => (child, child.get("countersigner")),
                _ => (&child["countersigner"], child.get("value_der")),
            };
            assert!(other.is_none(), "{child}");
            let member = if *kind == "rfc3161" {
                "value_der"
            } else {
                "der"
            };
            assert_eq!(at[member], *value);
        }
    }
}

#[test]
fn recursive_parse_fails_closed_at_the_default_depth_limit() {
    let (exit, json) = invoke(&["parse-nested-depth8.der"], &["--format", "cms"]);
    assert_eq!(exit, 0);
    assert_eq!(json["results"][0]["verification_performed"], false);
    let (exit, json) = invoke(&["parse-nested-depth9.der"], &["--format", "cms"]);
    assert_eq!(exit, 1);
    let error = &json["results"][0]["error"];
    assert_eq!(error["code"], "resource_limit_exceeded");
    assert_eq!(error["details"]["resource"], "inspection_depth");
    assert_eq!(error["stage"], "cms");
    assert!(
        error["message"]
            .as_str()
            .unwrap()
            .contains("limit exceeded")
    );
}

#[test]
fn inspects_cab_and_navx_without_authentication() {
    for (name, format) in [("good.cab", "cab"), ("good.navx", "navx")] {
        let (exit, json) = invoke(&[name], &["--format", format]);
        assert_eq!(exit, 0);
        assert_eq!(json["results"][0]["format"], format);
        assert_eq!(json["results"][0]["verification_performed"], false);
        assert!(
            !json["results"][0]["signatures"]
                .as_array()
                .unwrap()
                .is_empty()
        );
        let report: rssig_engine::domain::CommandReport<rssig_engine::domain::ParseFileResult> =
            serde_json::from_value(json.clone()).unwrap();
        assert_eq!(serde_json::to_value(report).unwrap(), json);
    }
}

/// `parse` runs the parser `--format` selects (PE by default) and never
/// detects a format: a security catalog is `invalid_pe` to the default and a
/// SignedData naming szOID_CTL to `--format cms`, where `verify` reports
/// `unsupported_format` (CLI candidate rule `format-detection`).
#[test]
fn parse_runs_the_selected_parser_on_a_security_catalog() {
    let (exit, json) = invoke(&["unsupported-format-catalog.cat"], &[]);
    assert_eq!(exit, 1);
    let error = &json["results"][0]["error"];
    assert_eq!(error["code"], "invalid_pe");
    assert_eq!(error["stage"], "pe");
    assert!(error["message"].as_str().unwrap().contains("missing MZ"));

    let (exit, json) = invoke(&["unsupported-format-catalog.cat"], &["--format", "cms"]);
    assert_eq!(exit, 0);
    let result = &json["results"][0];
    assert_eq!(result["format"], "cms");
    assert_eq!(result["verification_performed"], false);
    assert_eq!(
        result["signatures"][0]["content_type"],
        "1.3.6.1.4.1.311.10.1"
    );
}

/// `parse` walks an unsigned cabinet's tables before `unsigned`, through the
/// same `Cab::parse` as `verify`: an empty one is `invalid_cab`.
#[test]
fn parse_reports_a_malformed_cab_with_no_per_cabinet_reserve_as_invalid() {
    let (exit, json) = invoke(&["bad-cab-unsigned-empty.cab"], &["--format", "cab"]);
    assert_eq!(exit, 1);
    let error = &json["results"][0]["error"];
    assert_eq!(error["code"], "invalid_cab");
    assert_eq!(error["stage"], "cab");
    assert_eq!(error["message"], "empty CAB containers are unsupported");
}

/// PATH-033 (ALG-T008): `parse` reads a certificate as verification does, so a
/// certificate with an attribute type `55 04 80 03` (commonName with a padded
/// arc, which const-oid read as 2.5.4.3 and the report named commonName) fails
/// the file as `malformed_cms`.
#[test]
fn parse_rejects_a_certificate_with_a_non_minimal_name_attribute_oid() {
    let (exit, json) = invoke(&["bad-path-leaf-name-oid-padded.exe"], &[]);
    assert_eq!(exit, 1);
    let error = &json["results"][0]["error"];
    assert_eq!(error["code"], "malformed_cms");
    assert_eq!(error["stage"], "cms");
}

/// TSA-005 (TSA-T011): `parse` reads a TSTInfo policy as the DER OID it is, as
/// verification does: `2a 03` is 1.2.3, though const-oid refused it.
#[test]
fn parse_reports_a_short_der_policy_oid_of_a_timestamp_token() {
    let (exit, json) = invoke(&["tsa-good-policy-short.exe"], &[]);
    assert_eq!(exit, 0);
    let child = &json["results"][0]["signatures"][0]["inspection"]["signers"][0]["children"][0];
    assert_eq!(child["kind"], "rfc3161");
    assert_eq!(child["cms"]["inspection"]["tst_info"]["policy"], "1.2.3");
}

/// TSA-005 (TSA-T011): a policy `2a 80 01`, which const-oid read as 1.2.1, is
/// no DER OID: the file's whole result is `malformed_cms`, as for any other
/// malformed TSTInfo.
#[test]
fn parse_rejects_a_non_minimal_policy_oid_of_a_timestamp_token() {
    let (exit, json) = invoke(&["tsa-policy-nonminimal.exe"], &[]);
    assert_eq!(exit, 1);
    let error = &json["results"][0]["error"];
    assert_eq!(error["code"], "malformed_cms");
    assert_eq!(error["stage"], "cms");
}

/// TSA-005 (TSA-T011): `parse` reports the policies const-oid refused (41
/// octets, an arc past `u32::MAX`, a two-octet first sub-identifier) exactly.
#[test]
fn parse_reports_the_policy_oids_const_oid_refused() {
    for (file, policy) in [
        (
            "tsa-good-policy-long.exe",
            format!("1.2{}", ".1".repeat(40)),
        ),
        ("tsa-good-policy-wide-arc.exe", "1.2.4294967312.1".into()),
        ("tsa-good-policy-root-2.exe", "2.999.1".into()),
    ] {
        let (exit, json) = invoke(&[file], &[]);
        assert_eq!(exit, 0, "{file}");
        let child = &json["results"][0]["signatures"][0]["inspection"]["signers"][0]["children"][0];
        assert_eq!(
            child["cms"]["inspection"]["tst_info"]["policy"], policy,
            "{file}"
        );
    }
}

/// The first signature of a parsed file's report, for the OID reads of CMS-016.
fn first_signature(json: &Value) -> &Value {
    &json["results"][0]["signatures"][0]
}

/// CMS-016 (INSPECT-T004): `parse` reports a digestAlgorithms OID that is a
/// valid DER OID const-oid refused or misread as it was written: `2a 03` is
/// 1.2.3 (it failed the file `malformed_cms`) and `2a ff ff ff ff 0f` is
/// 1.2.34359738255 (const-oid read it as 1.2.4294967183).
#[test]
fn parse_reports_the_digest_algorithm_oids_const_oid_refused() {
    for (file, oid) in [
        ("oid-digest-set-short.exe", "1.2.3"),
        ("oid-digest-set-wide-arc.exe", "1.2.34359738255"),
    ] {
        let (exit, json) = invoke(&[file], &[]);
        assert_eq!(exit, 0, "{file}: {json}");
        let algorithms = first_signature(&json)["digest_algorithms"]
            .as_array()
            .unwrap();
        assert_eq!(algorithms.len(), 2, "{file}");
        assert_eq!(algorithms[0]["oid"], oid, "{file}");
        // The SHA-256 entry beside it is unchanged.
        assert_eq!(algorithms[1]["oid"], "2.16.840.1.101.3.4.2.1", "{file}");
    }
}

/// CMS-016 (INSPECT-T004): the SignerInfo's algorithm OIDs are read the same
/// way, so `bad-signer-digest-algorithm-oid-short.exe` (`2a 03`) parses, and
/// the non-minimal one (`2a 80 01`, which const-oid read as 1.2.1) does not.
#[test]
fn parse_reads_a_signer_infos_algorithm_oids_as_written() {
    for file in [
        "bad-signer-digest-algorithm-oid-short.exe",
        "bad-signer-digest-algorithm-oid-wide-arc.exe",
    ] {
        let (exit, json) = invoke(&[file], &[]);
        assert_eq!(exit, 0, "{file}: {json}");
        assert_eq!(json["results"][0]["ok"], true, "{file}");
    }
    let (exit, json) = invoke(&["bad-signer-digest-algorithm-oid-non-minimal.exe"], &[]);
    assert_eq!(exit, 1);
    let error = &json["results"][0]["error"];
    assert_eq!(error["code"], "malformed_cms");
    assert_eq!(error["stage"], "cms");
}

/// CMS-016 (INSPECT-T004): a non-minimal digestAlgorithms OID is no DER OID,
/// though const-oid read it as 1.2.1: the file's result is `malformed_cms`.
#[test]
fn parse_rejects_a_non_minimal_digest_algorithm_oid() {
    let (exit, json) = invoke(&["oid-digest-set-non-minimal.exe"], &[]);
    assert_eq!(exit, 1);
    let error = &json["results"][0]["error"];
    assert_eq!(error["code"], "malformed_cms");
    assert_eq!(error["stage"], "cms");
}

/// CMS-016 (INSPECT-T004): the encapsulated content type is read as written:
/// `2a 03` is `content_type` 1.2.3, and `2a 80 01` (read as 1.2.1) fails.
#[test]
fn parse_reads_the_content_type_oid_as_written() {
    let (exit, json) = invoke(&["oid-content-type-short.exe"], &[]);
    assert_eq!(exit, 0, "{json}");
    assert_eq!(first_signature(&json)["content_type"], "1.2.3");
    let (exit, json) = invoke(&["oid-content-type-non-minimal.exe"], &[]);
    assert_eq!(exit, 1);
    assert_eq!(json["results"][0]["error"]["code"], "malformed_cms");
}

/// CMS-016 (INSPECT-T004): the OIDs inside an opaque CertificateChoice are
/// read as DER OIDs too: a valid `2a 03` parses, and a non-minimal `2a 80 01`
/// (which const-oid read as 1.2.1) is `malformed_cms`.
#[test]
fn parse_reads_the_oids_of_opaque_certificate_choices_as_written() {
    for file in ["oid-other-choice-short.exe", "oid-opaque-choice-short.exe"] {
        let (exit, json) = invoke(&[file], &[]);
        assert_eq!(exit, 0, "{file}: {json}");
        // The certificate is reported, and the choice with its own envelope.
        let choices = first_signature(&json)["certificate_choices"]
            .as_array()
            .unwrap();
        assert_eq!(choices.len(), 3, "{file}");
        assert!(choices[2].get("certificate").is_none(), "{file}");
    }
    for file in [
        "oid-other-choice-non-minimal.exe",
        "oid-opaque-choice-non-minimal.exe",
    ] {
        let (exit, json) = invoke(&[file], &[]);
        assert_eq!(exit, 1, "{file}");
        assert_eq!(json["results"][0]["error"]["code"], "malformed_cms");
    }
}

/// CMS-016 (INSPECT-T004): a timestamp token's messageImprint hashAlgorithm
/// is read as written: `2a 03` is `imprint_algorithm.oid` 1.2.3, and the
/// non-minimal `2a 80 01` fails the file.
#[test]
fn parse_reads_the_imprint_algorithm_oid_of_a_timestamp_token_as_written() {
    let (exit, json) = invoke(&["tsa-imprint-oid-short.exe"], &[]);
    assert_eq!(exit, 0, "{json}");
    let child = &first_signature(&json)["inspection"]["signers"][0]["children"][0];
    assert_eq!(child["kind"], "rfc3161");
    assert_eq!(
        child["cms"]["inspection"]["tst_info"]["imprint_algorithm"]["oid"],
        "1.2.3"
    );
    let (exit, json) = invoke(&["tsa-imprint-oid-non-minimal.exe"], &[]);
    assert_eq!(exit, 1);
    assert_eq!(json["results"][0]["error"]["code"], "malformed_cms");
}

/// INSPECT-008: a report holds no octets of a part unless `--include der` asks
/// for them, and then differs in those members alone.
#[test]
fn a_report_holds_the_der_of_its_parts_only_when_asked() {
    /// The members under `value` that hold DER, taken out of it.
    fn strip(value: &mut Value) -> usize {
        match value {
            Value::Object(members) => {
                let before = members.len();
                let text = members.contains_key("value");
                members.retain(|name, _| {
                    !(name == "der"
                        || name.ends_with("_der")
                        || name.ends_with("_der_hex")
                        || name == "raw_value_hex" && text)
                });
                before - members.len() + members.values_mut().map(strip).sum::<usize>()
            }
            Value::Array(items) => items.iter_mut().map(strip).sum(),
            _ => 0,
        }
    }
    for (name, format) in [
        ("limit-depth-8.exe", "pe"),
        ("tsa-mixed.exe", "pe"),
        ("good-pe-certificate-choice.exe", "pe"),
        ("parse-rfc3161.der", "cms"),
        ("parse-limit-der-nodes-65536.der", "cms"),
    ] {
        let (exit, mut plain) = invoke(&[name], &["--format", format]);
        assert_eq!(exit, 0, "{name}");
        let (exit, mut whole) = invoke(&[name], &["--format", format, "--include", "der"]);
        assert_eq!(exit, 0, "{name}");
        assert!(strip(&mut whole) > 0, "{name}");
        assert_eq!(whole, plain, "{name}");
        assert_eq!(strip(&mut plain), 0, "{name}");
    }
}

/// INSPECT-008: a certificate or revocation choice that a report holds at
/// several places is written whole at the first, and by its digest after it.
#[test]
fn a_report_writes_a_repeated_choice_whole_once() {
    fn choices<'a>(cms: &'a Value, found: &mut Vec<&'a Value>) {
        found.extend(cms["certificate_choices"].as_array().unwrap());
        for signer in cms["inspection"]["signers"].as_array().unwrap() {
            for child in signer["children"].as_array().unwrap() {
                if let Some(cms) = child.get("cms") {
                    choices(cms, found);
                }
            }
        }
    }
    for flags in [&[][..], &["--include", "der"]] {
        let (exit, json) = invoke(&["limit-depth-8.exe"], flags);
        assert_eq!(exit, 0);
        let mut found = Vec::new();
        choices(&json["results"][0]["signatures"][0], &mut found);
        let mut seen = std::collections::BTreeSet::new();
        for choice in &found {
            let first = seen.insert(choice["sha256"].as_str().unwrap());
            assert_eq!(choice.get("certificate").is_some(), first, "{choice}");
            assert_eq!(choice.get("der").is_some(), first && !flags.is_empty());
            assert_eq!(choice["tag"], 48);
        }
        assert!(found.len() > seen.len());
    }
}
