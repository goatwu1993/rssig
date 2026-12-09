use super::support::*;
use serde_json::json;

#[test]
fn wide_valid_signers_stop_before_report_65() {
    let good = run_fixture("limit-wide-64.exe", TRUSTED);
    expect_success(&good);
    assert_eq!(good.success().signatures.len(), 64);
    for (file, resource) in [
        ("limit-wide-65.exe", "reports"),
        ("limit-entries-65.exe", "certificate_entries"),
    ] {
        let output = run_fixture(file, TRUSTED);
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
            json!({"resource":resource,"limit":64,"used":64,"requested":1})
        );
    }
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
