use super::support::*;
use serde_json::json;

/// LIMIT-003: at most 64 reports per verification. With one SignerInfo per
/// SignedData (CMS-017) and one certificate-table entry per PE (PE-008), a
/// signature is at most two reports, its own and its timestamp's:
/// `limit-reports-64.exe` holds 32 signatures with a PKCS#9
/// countersignature each, 64 reports, and verifies; `limit-reports-65.exe`
/// holds 33 in its one entry, and the 33rd's own report, charged before its
/// path search, is refused whole.
#[test]
fn the_65th_report_is_refused() {
    let good = run_fixture("limit-reports-64.exe", TRUSTED);
    expect_success(&good);
    let signatures = &good.success().signatures;
    assert_eq!(signatures.len(), 32);
    assert!(signatures.iter().all(|s| s.timestamp.is_some()));
    {
        let output = run_fixture("limit-reports-65.exe", TRUSTED);
        assert_eq!(output.exit_code, 1);
        assert_eq!(output.json["ok"], false);
        let result = &output.json["results"][0];
        assert_eq!(result["ok"], false);
        assert!(result.get("signatures").is_none());
        let error = &result["error"];
        assert_eq!(error["code"], "resource_limit_exceeded");
        assert_eq!(error["stage"], "cms");
        assert_eq!(
            error["details"],
            json!({"resource":"reports","limit":64,"used":64,"requested":1})
        );
    }
}

/// The failure of a file with a 65th report: `resource_limit_exceeded` at
/// `cms`, and no partial report.
fn refused(output: &Output, details: serde_json::Value) {
    assert_eq!(output.exit_code, 1);
    assert_eq!(output.json["ok"], false);
    let result = &output.json["results"][0];
    assert_eq!(result["ok"], false);
    assert!(result.get("signatures").is_none());
    let error = &result["error"];
    assert_eq!(error["code"], "resource_limit_exceeded");
    assert_eq!(error["stage"], "cms");
    assert_eq!(error["details"], details);
}

/// LIMIT-003: no limit counts certificate choices. The test publisher's
/// certificate, the test root and 254 or 255 OtherCertificateFormat choices,
/// carried as unverified (CMS-012), verify.
#[test]
fn certificate_choices_are_not_counted() {
    for (file, others) in [
        ("limit-certificates-256.exe", 254),
        ("limit-certificates-257.exe", 255),
    ] {
        let output = run_fixture(file, TRUSTED);
        expect_success(&output);
        let signatures = &output.success().signatures;
        assert_eq!(signatures.len(), 1);
        assert_eq!(signatures[0].embedded_certificates.len(), 2);
        assert_eq!(signatures[0].unverified_certificate_choices.len(), others);
    }
}

/// LIMIT-003: an RFC 3161 timestamp is a report as a countersignature is: 32
/// signatures, each with a token, are 64 and verify; with 33 the 33rd
/// signature's own report is the 65th.
#[test]
fn rfc3161_timestamps_count_as_reports() {
    let good = run_fixture("limit-cms-objects-64.exe", TRUSTED);
    expect_success(&good);
    let signatures = &good.success().signatures;
    assert_eq!(signatures.len(), 32);
    assert!(signatures.iter().all(|s| s.timestamp.is_some()));
    refused(
        &run_fixture("limit-cms-objects-65.exe", TRUSTED),
        json!({"resource":"reports","limit":64,"used":64,"requested":1}),
    );
}

/// LIMIT-003: a bundle and its packages share one count: a bundle of 64
/// signed packages spends 64 reports on its own signature and its first 63
/// packages', and the 64th package's is refused.
#[test]
fn the_64th_signed_package_of_a_bundle_is_refused() {
    refused(
        &run_fixture("limit-containers-65.msixbundle", TRUSTED),
        json!({"resource":"reports","limit":64,"used":64,"requested":1,"bundle_package":"p63.appx"}),
    );
}

/// LIMIT-003: no limit counts the certificates that reports list: 64 RDP
/// signers verify over 31 certificates and over 32, each report listing all.
#[test]
fn the_certificates_of_reports_are_not_counted() {
    for (file, certificates) in [
        ("limit-rdp-report-certificates-31.rdp", 31),
        ("limit-rdp-report-certificates-32.rdp", 32),
    ] {
        let output = run_fixture(file, TRUSTED);
        expect_success(&output);
        let signatures = &output.success().signatures;
        assert_eq!(signatures.len(), 64);
        assert!(
            signatures
                .iter()
                .all(|s| s.embedded_certificates.len() == certificates)
        );
    }
}

/// CMS-010 and CMS-017: the parser reads at most 64 SignerInfos per
/// SignedData. An Authenticode SignedData holds one, so the PE file that
/// pinned the cap now fails at its SignedData, 64 SignerInfos, before any
/// is checked; RDP keeps several signers and pins the cap: 64 signers
/// verify and 65 are the parser's invalid signer count.
#[test]
fn wide_signer_sets_meet_the_one_signer_rule_first() {
    let output = run_fixture("limit-wide-64.exe", TRUSTED);
    assert_eq!(output.exit_code, 1);
    let result = &output.json["results"][0];
    assert!(result.get("signatures").is_none());
    let error = &result["error"];
    assert_eq!(error["code"], "malformed_cms");
    assert_eq!(error["stage"], "cms");
    assert_eq!(error["details"], json!({"signer_infos": 64}));
    assert!(error.get("signature_outcomes").is_none());
    let good = run_fixture("limit-rdp-signers-64.rdp", TRUSTED);
    expect_success(&good);
    assert_eq!(good.success().signatures.len(), 64);
    let bad = run_fixture("limit-rdp-signers-65.rdp", TRUSTED);
    assert_eq!(bad.exit_code, 1);
    let error = &bad.json["results"][0]["error"];
    assert_eq!(error["code"], "malformed_cms");
    assert_eq!(error["stage"], "cms");
    assert!(
        error["detail"]
            .as_str()
            .unwrap()
            .contains("invalid signer count"),
        "{error}"
    );
}

/// LIMIT-001: no limit counts a verification's path searches. In
/// `good-rdp-eku-retry-ca.rdp` the CA admits serverAuth only, so each signer
/// takes two: 32 repeats of its one signer are 64 searches and 33 are 66, and
/// both files verify.
#[test]
fn path_searches_are_not_counted() {
    let arguments: Vec<&str> = TRUSTED
        .iter()
        .copied()
        .chain(["--crl", "fixtures/rdp-eku-retry-ca.crl"])
        .collect();
    for (file, signers) in [
        ("limit-rdp-searches-32.rdp", 32),
        ("limit-rdp-searches-33.rdp", 33),
    ] {
        let output = run_fixture(file, &arguments);
        expect_success(&output);
        assert_eq!(output.success().signatures.len(), signers);
    }
}

#[test]
fn rejects_deep_malformed_child_before_decoding() {
    let good = run_fixture("limit-depth-8.exe", TRUSTED);
    expect_success(&good);
    assert_eq!(good.success().signatures.len(), 9);
    assert_eq!(good.success().signatures[8].nested_depth, 8);
    let bad = run_fixture("limit-depth-9-malformed.exe", TRUSTED);
    assert_eq!(bad.exit_code, 1);
    let result = &bad.json["results"][0];
    assert_eq!(result["ok"], false);
    assert!(result.get("signatures").is_none());
    assert_eq!(result["error"]["code"], "malformed_cms");
    assert_eq!(result["error"]["stage"], "cms");
    assert_eq!(
        result["error"]["details"],
        json!({"resource":"nesting","limit":8,"used":8,"requested":1})
    );
}
