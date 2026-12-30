use super::support::*;
use serde_json::json;

/// LIMIT-003: a file has at most 64 reports, one a signature and one its
/// timestamp's. `limit-reports-64.exe` holds 32 signatures with a PKCS#9
/// countersignature each and verifies; `limit-reports-65.exe` holds 33, and
/// the 33rd's own report is refused, with integrity only too.
#[test]
fn the_65th_report_is_refused() {
    let good = run_fixture("limit-reports-64.exe", TRUSTED);
    expect_success(&good);
    let signatures = &good.success().signatures;
    assert_eq!(signatures.len(), 32);
    assert!(signatures.iter().all(|s| s.timestamp.is_some()));
    let integrity: &[&str] = &["verify", "--integrity-only", "--time", "1800000000"];
    for arguments in [TRUSTED, integrity] {
        refused(&run_fixture("limit-reports-65.exe", arguments));
    }
}

/// The failure of a file of 65 reports: `resource_limit_exceeded` at `cms`,
/// and no partial report.
fn refused(output: &Output) {
    refused_with(
        output,
        json!({"resource":"signatures_and_timestamps","limit":64,"used":64,"requested":1}),
    );
}

fn refused_with(output: &Output, details: serde_json::Value) {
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

/// LIMIT-003: under `any` a nested signature set aside whole, one that does not
/// parse or one of several SignerInfos (CMS-017), takes one of the 64 as every
/// signature examined does. Beside a signature with a PKCS#9 countersignature,
/// which are two, 62 verify and the 63rd is refused.
#[test]
fn the_65th_is_refused_when_it_is_a_signature_set_aside_whole() {
    let any = [TRUSTED, &["--signatures", "any"]].concat();
    for kind in ["unparsable", "two-signers"] {
        let good = run_fixture(&format!("limit-set-aside-{kind}-62.exe"), &any);
        expect_success(&good);
        let result = good.success();
        let verified: Vec<_> = result.signatures.iter().filter(|s| s.verified).collect();
        assert_eq!(verified.len(), 1);
        assert!(verified[0].timestamp.is_some());
        let failed = result.signatures.iter().filter(|s| !s.verified);
        assert_eq!(failed.count(), 62);
        refused(&run_fixture(
            &format!("limit-set-aside-{kind}-63.exe"),
            &any,
        ));
    }
}

/// LIMIT-003: nothing counts a file's CertificateChoices. The test publisher's
/// certificate, the test root and 254 or 255 OtherCertificateFormat choices,
/// carried as unverified (CMS-012), verify.
#[test]
fn certificate_choices_are_not_counted() {
    for (choices, others) in [(256, 254), (257, 255)] {
        let file = format!("limit-certificates-{choices}.exe");
        let good = run_fixture(&file, TRUSTED);
        expect_success(&good);
        let signatures = &good.success().signatures;
        assert_eq!(signatures.len(), 1);
        assert!(signatures[0].verified);
        // The command's JSON names the signer; the library gives what its
        // SignedData carries.
        let verification = verify_library_as(&file, TRUSTED).unwrap();
        let signature = verification.signatures()[0].result().unwrap();
        assert_eq!(signature.certificates().len(), 2);
        assert_eq!(signature.other_certificate_choices().len(), others);
    }
}

/// LIMIT-003: an RFC 3161 token takes a report as a countersignature does: 32
/// signatures, each with one, are 64 and verify; the 33rd signature is refused.
#[test]
fn the_65th_report_is_refused_beside_rfc_3161_tokens() {
    let good = run_fixture("limit-cms-objects-64.exe", TRUSTED);
    expect_success(&good);
    let signatures = &good.success().signatures;
    assert_eq!(signatures.len(), 32);
    assert!(signatures.iter().all(|s| s.timestamp.is_some()));
    refused(&run_fixture("limit-cms-objects-65.exe", TRUSTED));
}

/// LIMIT-003: a bundle and its members share the 64: the bundle's signature
/// and those of its first 63 members are 64, and the 64th member's is refused.
#[test]
fn the_65th_report_is_refused_in_a_bundle() {
    refused_with(
        &run_fixture("limit-containers-65.msixbundle", TRUSTED),
        json!({
            "resource": "signatures_and_timestamps", "limit": 64, "used": 64, "requested": 1,
            "bundle_package": "p63.appx",
        }),
    );
}

/// LIMIT-003: nothing counts what the reports list: 64 RDP signers over 31 or
/// 32 certificates verify.
#[test]
fn certificates_listed_by_reports_are_not_counted() {
    for certificates in [31, 32] {
        let file = format!("limit-rdp-report-certificates-{certificates}.rdp");
        let good = run_fixture(&file, TRUSTED);
        expect_success(&good);
        let signatures = &good.success().signatures;
        assert_eq!(signatures.len(), 64);
        assert!(signatures.iter().all(|s| s.verified));
        // The command's JSON names each signer; the library gives what its
        // SignedData carries.
        let verification = verify_library_as(&file, TRUSTED).unwrap();
        assert_eq!(verification.signatures().len(), 64);
        assert_eq!(verification.verified().count(), 64);
        assert!(
            verification
                .verified()
                .all(|signature| signature.certificates().len() == certificates)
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

/// LIMIT-001: nothing counts a file's path searches. In
/// `good-rdp-eku-retry-ca.rdp` the CA admits serverAuth only, so each signer
/// takes two: 32 and 33 repeats of its one signer verify, with 64 and 66.
#[test]
fn path_searches_are_not_counted() {
    let arguments: Vec<&str> = TRUSTED
        .iter()
        .copied()
        .chain(["--crl", "fixtures/rdp-eku-retry-ca.crl"])
        .collect();
    for signers in [32, 33] {
        let good = run_fixture(&format!("limit-rdp-searches-{signers}.rdp"), &arguments);
        expect_success(&good);
        assert_eq!(good.success().signatures.len(), signers);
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
