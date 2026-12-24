use super::support::*;
#[test]
fn cms_signer_selection_is_independent_of_certificate_order() {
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
    let mut selected = None;
    for name in [
        "good-cms-signer-duplicate.exe",
        "good-cms-signer-reordered.exe",
    ] {
        let out = run_fixture(name, &args);
        assert_eq!(out.exit_code, 0);
        // The signer selected and the path it was trusted through: what the
        // answer names, and the certificates and the judgement the library's
        // result holds.
        let signature = &out.json["results"][0]["signatures"][0];
        let verification = verify_library_as(name, &args).unwrap();
        let verified = first_verified(&verification);
        let path = verified.path().unwrap();
        let current = (
            (signature["signer"].clone(), signature["path"].clone()),
            certificate_report(verified.signer()),
            path.certificates()
                .iter()
                .map(certificate_report)
                .collect::<Vec<_>>(),
            (
                path.validation_time(),
                path.lifetime_signing(),
                serde_json::to_value(path.required_eku()).unwrap(),
                *path.revocation(),
            ),
        );
        assert!(current.0.0.is_object() && current.0.1.is_array());
        if let Some(previous) = &selected {
            assert_eq!(previous, &current);
        }
        selected = Some(current);
        assert_eq!(out.json["results"][0]["policy"]["revocation"], "crl");
    }
    for name in [
        "bad-cms-signer-key-last.exe",
        "bad-cms-signer-key-first.exe",
        "bad-cms-signer-policy-first.exe",
        "bad-cms-signer-policy-last.exe",
    ] {
        let out = run_fixture(name, &args);
        assert_eq!(out.exit_code, 1, "{name}");
        let e = &out.json["results"][0]["error"];
        assert_eq!(e["code"], "ambiguous_signer_certificate", "{name}: {e}");
        assert_eq!(e["stage"], "cms");
        assert_eq!(e["details"]["matching_certificates"], 2);
    }
    let missing = run_fixture("bad-cms-signer-missing.exe", &args);
    assert_eq!(missing.exit_code, 1);
    assert_eq!(
        missing.json["results"][0]["error"]["code"],
        "invalid_signature"
    );
}
