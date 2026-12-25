use super::support::*;
use serde_json::json;

/// The `reports` budget, 64 per verification (docs/verification-budgets.md). With one SignerInfo per
/// SignedData (CMS-017) and one certificate-table entry per PE (PE-008), a
/// signature is at most two reports, its own and its timestamp's:
/// `limit-reports-64.exe` holds 32 signatures with a PKCS#9
/// countersignature each, 64 reports (and 64 path searches, the signer's
/// and the TSA's), and verifies; `limit-reports-65.exe` holds 33 in its one
/// entry, and the 33rd's own report, charged before its path search, is
/// refused whole.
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

/// The failure of a file a LIMIT-003 budget refuses: `resource_limit_exceeded`
/// at `cms` with the first refused charge, and no partial report.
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

/// LIMIT-003: under `any` a nested signature set aside whole, one that does not
/// parse or one of several SignerInfos (CMS-017), takes one of the 64 as every
/// signature examined does. Beside a signature with a PKCS#9 countersignature,
/// which are two and one CMS object, 62 verify and the 63rd is refused, though
/// `cms_objects` has room for it.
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
        refused(
            &run_fixture(&format!("limit-set-aside-{kind}-63.exe"), &any),
            json!({"resource":"reports","limit":64,"used":64,"requested":1}),
        );
    }
}

/// LIMIT-003's `certificates`, 256 CertificateChoices per verification, each
/// charged as its SignedData is framed: the test publisher's certificate,
/// the test root and 254 OtherCertificateFormat choices, carried as
/// unverified (CMS-012), verify, and a 257th choice is refused before any
/// choice is decoded.
#[test]
fn the_257th_certificate_choice_is_refused() {
    let good = run_fixture("limit-certificates-256.exe", TRUSTED);
    expect_success(&good);
    let signatures = &good.success().signatures;
    assert_eq!(signatures.len(), 1);
    assert!(signatures[0].verified);
    // The command's JSON names the signer; the library gives what its
    // SignedData carries.
    let verification = verify_library_as("limit-certificates-256.exe", TRUSTED).unwrap();
    let signature = verification.signatures()[0].result().unwrap();
    assert_eq!(signature.certificates().len(), 2);
    assert_eq!(signature.other_certificate_choices().len(), 254);
    refused(
        &run_fixture("limit-certificates-257.exe", TRUSTED),
        json!({"resource":"certificates","limit":256,"used":256,"requested":1}),
    );
}

/// LIMIT-003's `cms_objects`, 64 SignedData per verification, RFC 3161
/// tokens included: 32 signatures, each with a token, are 64 and verify; with
/// 33 the 33rd signature's own SignedData is refused before its report and
/// path search, which are also at 64.
#[test]
fn the_65th_cms_object_is_refused() {
    let good = run_fixture("limit-cms-objects-64.exe", TRUSTED);
    expect_success(&good);
    let signatures = &good.success().signatures;
    assert_eq!(signatures.len(), 32);
    assert!(signatures.iter().all(|s| s.timestamp.is_some()));
    refused(
        &run_fixture("limit-cms-objects-65.exe", TRUSTED),
        json!({"resource":"cms_objects","limit":64,"used":64,"requested":1}),
    );
}

/// LIMIT-003's `containers`, 64 per verification, the outer bundle and each
/// member: a bundle of 64 signed members spends 64 on itself and its first
/// 63, and the 64th member is refused before it is parsed.
#[test]
fn the_65th_container_is_refused() {
    refused(
        &run_fixture("limit-containers-65.msixbundle", TRUSTED),
        json!({"resource":"containers","limit":64,"used":64,"requested":1}),
    );
}

/// LIMIT-003's `report_certificates`, 4,096 slots per verification: each
/// RDP signer reserves the SignedData's certificates and one more for its
/// report, and its path search the certificates and every configured root.
/// With 64 signers and one root, 31 certificates spend exactly 4,096 and
/// verify; 32 spend 66 a signer, so the 63rd signer's report (33) finds
/// 4,092 spent.
#[test]
fn report_certificate_slots_past_4096_are_refused() {
    let good = run_fixture("limit-rdp-report-certificates-31.rdp", TRUSTED);
    expect_success(&good);
    let signatures = &good.success().signatures;
    assert_eq!(signatures.len(), 64);
    assert!(signatures.iter().all(|s| s.verified));
    // The command's JSON names each signer; the library gives what its
    // SignedData carries.
    let verification = verify_library_as("limit-rdp-report-certificates-31.rdp", TRUSTED).unwrap();
    assert_eq!(verification.signatures().len(), 64);
    assert!(
        verification
            .verified()
            .all(|signature| signature.certificates().len() == 31)
    );
    assert_eq!(verification.verified().count(), 64);
    refused(
        &run_fixture("limit-rdp-report-certificates-32.rdp", TRUSTED),
        json!({"resource":"report_certificates","limit":4096,"used":4092,"requested":33}),
    );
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

/// LIMIT-001, LIMIT-T016: a search is counted in `path_searches` as it
/// begins, 64 per verification, and an RDP usage retry is another search. In
/// `good-rdp-eku-retry-ca.rdp` the CA admits serverAuth only, so each signer
/// takes two: 32 repeats of its one signer use all 64, and the first search of
/// the 33rd is the 65th, refused whole although every signer verifies. Each
/// signer also counts one report, so no other counter stops either file
/// first. Of `path_searches`, `path_work`, `name_constraint_comparisons` and
/// `policy_steps` it is the one a CLI input reaches: the other three stop a
/// search at its own limit first
/// (`the_allowances_are_the_searches_worth_of_each_own_limit`).
#[test]
fn the_65th_path_search_is_refused_path_searches() {
    let arguments: Vec<&str> = TRUSTED
        .iter()
        .copied()
        .chain(["--crl", "fixtures/rdp-eku-retry-ca.crl"])
        .collect();
    let good = run_fixture("limit-rdp-searches-32.rdp", &arguments);
    expect_success(&good);
    assert_eq!(good.success().signatures.len(), 32);
    let bad = run_fixture("limit-rdp-searches-33.rdp", &arguments);
    assert_eq!(bad.exit_code, 1);
    assert_eq!(bad.json["ok"], false);
    let result = &bad.json["results"][0];
    assert_eq!(result["ok"], false);
    assert!(result.get("signatures").is_none());
    let error = &result["error"];
    assert_eq!(error["code"], "resource_limit_exceeded");
    assert_eq!(error["stage"], "cms");
    assert_eq!(
        error["details"],
        json!({"resource":"path_searches","limit":64,"used":64,"requested":1})
    );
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
