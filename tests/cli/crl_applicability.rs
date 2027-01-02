//! CRL-T001 CRL applicability: unusable CRLs outside the chain are excluded. A CRL
//! from a chain issuer that is stale or structurally invalid fails closed when it
//! is the only one for the certificate, and is set aside when another CRL of
//! that issuer is usable (the best CRL decides, as in OpenSSL and Bouncy Castle).
//! The cRLSign tests use the PATH-T001 chain, whose issuer variants differ only in
//! KeyUsage. The distribution-point tests use PATH-T001 signers and one intermediate
//! that list CRL distribution points in several forms, issuer and root CRLs
//! scoped by issuingDistributionPoint, and a root CRL revoking the intermediate.

use super::support::*;
use serde_json::Value;

const T: &str = "1800000000";

/// The file is accepted with revocation checked and its first signature
/// verified: every certificate of its paths below the root has a status of
/// `good`, decided by a CRL (`policy.revocation` `crl`).
fn status_good(output: &Output, context: &str) {
    let result = &output.json["results"][0];
    assert_eq!(result["ok"], true, "{context}");
    assert_eq!(result["policy"]["revocation"], "crl", "{context}");
    assert_eq!(result["signatures"][0]["verified"], true, "{context}");
}

/// The first signature's warnings that a CRL without nextUpdate decided the
/// status of a certificate of its signer's path, each as the certificate's
/// SHA-256 and the CRL's.
fn decided_without_next_update(output: &Output) -> Vec<(String, String)> {
    let warnings = output.json["results"][0]["signatures"][0]["warnings"]
        .as_array()
        .unwrap();
    let decided = warnings
        .iter()
        .filter(|w| w["code"] == "decided_without_next_update" && w["path"] == "signer");
    let text = |value: &Value| value.as_str().unwrap().to_owned();
    decided
        .map(|w| (text(&w["certificate_sha256"]), text(&w["crl_sha256"])))
        .collect()
}

fn run_with(extra: &str) -> Output {
    run_fixture(
        "good-countersignature.exe",
        &[
            "verify",
            "--no-system-roots",
            "--roots",
            "fixtures/root.der",
            "--crl",
            "fixtures/good.crl",
            "--crl",
            &format!("fixtures/{extra}"),
            "--time",
            T,
        ],
    )
}

/// The chain issuer's CRL `crl` alone, without `good.crl`.
fn run_alone(crl: &str) -> Output {
    run_fixture(
        "good-countersignature.exe",
        &[
            "verify",
            "--no-system-roots",
            "--roots",
            "fixtures/root.der",
            "--crl",
            &format!("fixtures/{crl}"),
            "--time",
            T,
        ],
    )
}

#[test]
fn crl_an_unusable_chain_issuer_crl_is_set_aside_beside_a_usable_one() {
    for extra in [
        "crl-root-no-next-update.crl",
        "expired.crl",
        "crl-root-aki-expired.crl",
        "crl-root-malformed-aki.crl",
        "crl-root-signed-other-aki-expired.crl",
        "crl-root-unknown-critical-extension.crl",
        "crl-root-critical-crl-number.crl",
        "crl-root-delta.crl",
        "crl-root-indirect.crl",
        "crl-root-entry-critical-extension.crl",
        "crl-root-delta-expired.crl",
        "crl-root-idp-user-certs.crl",
        "crl-root-idp-ca-certs.crl",
        "crl-root-aki-issuer-serial-expired.crl",
        "crl-root-idp-named-point.crl",
    ] {
        let output = run_with(extra);
        expect_success(&output);
        status_good(&output, extra);
    }
}

#[test]
fn crl_unrelated_issuer_crls_are_excluded_whatever_their_fault() {
    for extra in [
        "crl-unrelated-expired.crl",
        "crl-unrelated-not-yet-valid.crl",
        "crl-unrelated-no-next-update.crl",
    ] {
        let output = run_with(extra);
        expect_success(&output);
        status_good(&output, extra);
    }
}

/// CRL-002, CRL-069 (CRL-T098): a chain issuer's CRL without nextUpdate claims no
/// expiry, so it is current and clears the certificates it covers, as in
/// OpenSSL, BoringSSL and Bouncy Castle. The signature warns of each
/// certificate whose status such a CRL decided, with that CRL
/// (`decided_without_next_update`), and has no such warning when every
/// deciding CRL has nextUpdate. On the countersigned file the root's CRL
/// decides for the signer and the countersigner alike.
#[test]
fn crl_002_a_crl_without_next_update_clears_and_is_named_as_deciding() {
    use rssig_engine::domain::{WarnedPath, Warning};
    // The signature's warnings, and the warning that `crl` decided for the
    // first certificate of the signer's path or of the timestamp's.
    let warned = |output: &Output, path: &str, crl: &str| {
        let signature = &output.json["results"][0]["signatures"][0];
        let certificates = match path {
            "signer" => &signature["path"],
            _ => &signature["timestamp"]["path"],
        };
        let warning = serde_json::json!({
            "code": "decided_without_next_update",
            "path": path,
            "certificate_sha256": certificates[0]["sha256"],
            "crl_sha256": crl,
        });
        (signature["warnings"].clone(), warning)
    };
    let shaped = run_pe64(&["crl-root-no-next-update-aki.crl"]);
    expect_success(&shaped);
    // The store's CRLs are the library's to give.
    let held = verify_library(
        "good-pe64.exe",
        &["root.der"],
        &["crl-root-no-next-update-aki.crl"],
        1_800_000_000,
    )
    .unwrap();
    let crls = held.crls();
    assert_eq!(crls.len(), 1);
    assert_eq!(crls[0].next_update(), None);
    assert_eq!(
        crls[0].sha256(),
        fixture_sha256("crl-root-no-next-update-aki.crl")
    );
    let (warnings, signer) = warned(&shaped, "signer", crls[0].sha256());
    assert_eq!(warnings, serde_json::json!([signer]));
    // The typed answer carries the same.
    let typed = shaped.success().signatures[0].warnings.as_ref().unwrap();
    assert_eq!(typed.len(), 1);
    match &typed[0] {
        Warning::DecidedWithoutNextUpdate {
            path, crl_sha256, ..
        } => {
            assert_eq!(*path, WarnedPath::Signer);
            assert_eq!(crl_sha256, crls[0].sha256());
        }
        other => panic!("{other:?}"),
    }
    // With nextUpdate, there is no warning.
    let dated = run_pe64(&["good.crl"]);
    expect_success(&dated);
    assert_eq!(
        dated.json["results"][0]["signatures"][0]["warnings"],
        serde_json::json!([])
    );
    let countersigned = run_alone("crl-root-no-next-update.crl");
    expect_success(&countersigned);
    let crl = fixture_sha256("crl-root-no-next-update.crl");
    let (warnings, signer) = warned(&countersigned, "signer", &crl);
    let (_, timestamp) = warned(&countersigned, "timestamp", &crl);
    assert_ne!(
        signer["certificate_sha256"],
        timestamp["certificate_sha256"]
    );
    assert_eq!(warnings, serde_json::json!([signer, timestamp]));
}

#[test]
fn crl_chain_issuer_stale_crl_still_fails_closed() {
    let output = run_alone("expired.crl");
    expect_failure(
        &output,
        1,
        "crl_expired",
        "CRL expired",
        Some("revocation"),
        None,
    );
    assert_eq!(
        output.json["results"][0]["error"]["details"]["validation_time"],
        1_800_000_000u64
    );
}

#[test]
fn crl_only_unrelated_crls_leave_revocation_unknown() {
    let output = run_fixture(
        "good-countersignature.exe",
        &[
            "verify",
            "--no-system-roots",
            "--roots",
            "fixtures/root.der",
            "--crl",
            "fixtures/crl-unrelated-expired.crl",
            "--time",
            T,
        ],
    );
    expect_failure(
        &output,
        1,
        "revocation_unknown",
        "Revocation status unknown",
        Some("revocation"),
        None,
    );
}

#[test]
fn crl_naming_another_authority_key_is_excluded() {
    // Same issuer name as the root, but its authorityKeyIdentifier names a
    // different key, so it cannot be the CRL of the chain's issuer.
    expect_success(&run_with("crl-root-name-other-aki-expired.crl"));
}

#[test]
fn crl_naming_the_issuer_key_still_fails_closed_when_stale() {
    let output = run_alone("crl-root-aki-expired.crl");
    expect_failure(
        &output,
        1,
        "crl_expired",
        "CRL expired",
        Some("revocation"),
        None,
    );
}

#[test]
fn crl_malformed_authority_key_identifier_fails_closed() {
    let output = run_alone("crl-root-malformed-aki.crl");
    expect_failure(
        &output,
        1,
        "invalid_crl",
        "Invalid CRL",
        Some("revocation"),
        Some("authorityKeyIdentifier"),
    );
}

#[test]
fn crl_chain_issuer_signature_is_never_excluded_by_a_mismatched_aki() {
    // Signed by the root's own key, so a differing authorityKeyIdentifier
    // cannot make it irrelevant: the stale CRL still fails closed.
    let output = run_alone("crl-root-signed-other-aki-expired.crl");
    expect_failure(
        &output,
        1,
        "crl_expired",
        "CRL expired",
        Some("revocation"),
        None,
    );
}

#[test]
fn crl_unrelated_crl_with_malformed_aki_is_excluded() {
    expect_success(&run_with("crl-unrelated-malformed-aki.crl"));
}

#[test]
fn crl_unsupported_crl_features_from_a_chain_issuer_are_typed() {
    for (file, reason) in [
        (
            "crl-root-unknown-critical-extension.crl",
            "unknown_critical_extension",
        ),
        (
            "crl-root-entry-critical-extension.crl",
            "unknown_critical_extension",
        ),
        ("crl-root-delta.crl", "delta_crl"),
        ("crl-root-delta-expired.crl", "delta_crl"),
        ("crl-root-indirect.crl", "indirect_crl"),
    ] {
        let output = run_alone(file);
        expect_failure(
            &output,
            1,
            "invalid_crl",
            "Invalid CRL",
            Some("revocation"),
            None,
        );
        let details = &output.json["results"][0]["error"]["details"];
        assert_eq!(details["reason"], reason, "{file}");
        assert!(details["crl"]["sha256"].is_string(), "{file}");
        assert!(details["crl"].get("der_hex").is_none(), "{file}");
    }
}

/// CRL-052: a CRL that marks its cRLNumber critical, which RFC 5280 section
/// 5.2.3 forbids, is unusable as OpenSSL and Bouncy Castle find it: an
/// unhandled critical extension, though webpki reads the number and accepts
/// it. Alone it fails closed and a source may replace it (CRL-020); beside a
/// usable CRL it is set aside (above).
#[test]
fn crl_052_a_crl_with_a_critical_crl_number_is_unusable() {
    let output = run_alone("crl-root-critical-crl-number.crl");
    expect_failure(
        &output,
        1,
        "invalid_crl",
        "Invalid CRL",
        Some("revocation"),
        None,
    );
    let details = &output.json["results"][0]["error"]["details"];
    assert_eq!(details["reason"], "unknown_critical_extension");
    assert_eq!(
        details["crl"]["sha256"],
        fixture_sha256("crl-root-critical-crl-number.crl")
    );
    // Treated exactly as an unknown critical extension: the same failure
    // names the same certificates, replaceable, apart from the CRL itself.
    let unknown = run_alone("crl-root-unknown-critical-extension.crl");
    let without_crl = |details: &serde_json::Value| {
        let mut details = details.clone();
        details.as_object_mut().unwrap().remove("crl");
        details
    };
    assert_eq!(
        without_crl(details),
        without_crl(&unknown.json["results"][0]["error"]["details"])
    );
    assert!(
        details["certificates_with_replaceable_crl"]
            .as_array()
            .is_some_and(|certificates| !certificates.is_empty())
    );
}

/// CRL-052: a newer CRL that marks its cRLNumber critical and does not list
/// the signer no longer clears an older CRL's listing, as the usable
/// `good.crl` of the same thisUpdate does (CRL-016).
#[test]
fn crl_052_a_newer_crl_with_a_critical_crl_number_does_not_clear_a_listing() {
    // The case rests on the critical CRL being newer than the listing and
    // as new as good.crl, the usable CRL that does clear it.
    let this_update = |name: &str| {
        let bytes = std::fs::read(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/fixtures")
                .join(name),
        )
        .unwrap();
        <x509_cert::crl::CertificateList as x509_cert::der::Decode>::from_der(&bytes)
            .unwrap()
            .tbs_cert_list
            .this_update
            .to_unix_duration()
    };
    let critical = this_update("crl-root-critical-crl-number.crl");
    assert!(critical > this_update("crl-root-superseded-revoked.crl"));
    assert_eq!(critical, this_update("good.crl"));
    for (newer, revoked) in [
        ("good.crl", false),
        ("crl-root-critical-crl-number.crl", true),
    ] {
        let output = run_fixture(
            "good-countersignature.exe",
            &[
                "verify",
                "--no-system-roots",
                "--roots",
                "fixtures/root.der",
                "--crl",
                &format!("fixtures/{newer}"),
                "--crl",
                "fixtures/crl-root-superseded-revoked.crl",
                "--time",
                T,
            ],
        );
        if revoked {
            expect_failure(
                &output,
                1,
                "certificate_revoked",
                "Certificate revoked",
                Some("revocation"),
                None,
            );
        } else {
            expect_success(&output);
        }
    }
}

#[test]
fn crl_unknown_noncritical_crl_extension_is_ignored() {
    expect_success(&run_with("crl-root-unknown-noncritical-extension.crl"));
}

fn run_path(input: &str) -> Output {
    run_path_crls(input, &["path-issuer.crl"])
}

#[test]
fn crl_from_an_issuer_without_crl_sign_is_rejected() {
    let output = run_path("crl-ca-no-crl-sign.exe");
    expect_failure(
        &output,
        1,
        "invalid_key_usage",
        "Invalid key usage",
        Some("revocation"),
        None,
    );
}

#[test]
fn crl_from_an_issuer_with_crl_sign_is_used() {
    revocation_good(&run_path("crl-ca-crl-sign.exe"));
}

#[test]
fn crl_path_building_falls_back_to_the_issuer_with_crl_sign() {
    let fallback = run_path("crl-ca-crl-sign-fallback.exe");
    let usable = run_path("crl-ca-crl-sign.exe");
    expect_success(&fallback);
    let chain = |output: &Output| output.json["results"][0]["signatures"][0]["path"].clone();
    assert_eq!(chain(&usable).as_array().unwrap().len(), 3);
    assert_eq!(chain(&fallback), chain(&usable));
}

#[test]
fn crl_aki_without_key_identifier_is_matched_by_issuer_name() {
    // authorityCertIssuer/serial alone cannot exclude a CRL: the stale CRL
    // from the chain issuer's name still fails closed.
    let output = run_alone("crl-root-aki-issuer-serial-expired.crl");
    expect_failure(
        &output,
        1,
        "crl_expired",
        "CRL expired",
        Some("revocation"),
        None,
    );
}

#[test]
fn crl_named_distribution_point_crl_without_matching_certificate_point_fails_closed() {
    // The signer lists no CRL distribution points, so a CRL scoped to a named
    // point may be a partition that does not cover it.
    let output = run_alone("crl-root-idp-named-point.crl");
    expect_failure(
        &output,
        1,
        "invalid_crl",
        "Invalid CRL",
        Some("revocation"),
        None,
    );
    let details = &output.json["results"][0]["error"]["details"];
    assert_eq!(details["reason"], "distribution_point_scope");
}

fn run_path_root(root: &str) -> Output {
    run_path_with(root, "good-path-basic.exe", &["path-issuer.crl"])
}

/// The PATH-T001 issuer, whose status the root's CRL decides.
const PATH_ISSUER: &str = "d04249adc82c33d5cc0b2de207defa23a91114277340d310e10c34d6a95d54ea";
/// `path-root.crl`, the root's CRL for that issuer.
const PATH_ROOT_CRL: &str = "414c61c3355c219d55f3ca43a3d6394f7fa865766d88e40217e1a53018dae514";

#[test]
fn crl_from_a_root_whose_key_usage_lacks_crl_sign_is_invalid_key_usage() {
    // CRL-015: a configured root's KeyUsage, when present, must include
    // cRLSign, as an intermediate's must.
    let output = run_path_root("crl-root-no-crl-sign.der");
    expect_failure(
        &output,
        1,
        "invalid_key_usage",
        "Invalid key usage",
        Some("revocation"),
        Some("a CRL's issuer does not have the cRLSign key usage"),
    );
    let details = &output.json["results"][0]["error"]["details"];
    assert_eq!(details["affected_certificate"]["sha256"], PATH_ISSUER);
    assert_eq!(details["crl"]["sha256"], PATH_ROOT_CRL);
    assert!(details.get("reason").is_none());
}

#[test]
fn crl_from_a_root_whose_key_usage_does_not_decode_is_invalid_key_usage() {
    // CRL-053: such a KeyUsage cannot grant cRLSign; CRL-054: the failure says
    // why, as PATH-013 does for a path certificate.
    let output = run_path_root("crl-root-malformed-key-usage.der");
    expect_failure(
        &output,
        1,
        "invalid_key_usage",
        "Invalid key usage",
        Some("revocation"),
        Some("a CRL's issuer does not have the cRLSign key usage"),
    );
    let details = &output.json["results"][0]["error"]["details"];
    assert_eq!(details["affected_certificate"]["sha256"], PATH_ISSUER);
    assert_eq!(details["crl"]["sha256"], PATH_ROOT_CRL);
    assert_eq!(details["reason"], "malformed_extension");
    assert_eq!(details["extension"], "2.5.29.15");
    assert_eq!(
        details["certificate_sha256"],
        "a9885fa6f6967b533b4733e22e43e65c85bb0d9232caeb137c34372ceaaba74b"
    );
    let root = fixture_certificate("crl-root-malformed-key-usage.der").tbs_certificate;
    assert!(root.get::<x509_cert::ext::pkix::KeyUsage>().is_err());
}

#[test]
fn a_root_whose_key_usage_does_not_decode_is_named_by_the_bytes_it_was_given_in() {
    // CRL-054, PATH-031 (PATH-T030): the root is written with `critical FALSE`,
    // which it does not re-encode with, so its fingerprint is that of the file.
    use sha2::Digest;
    let file = "crl-root-malformed-key-usage-explicit-false.der";
    let bytes = std::fs::read(format!(
        "{}/tests/fixtures/{file}",
        env!("CARGO_MANIFEST_DIR")
    ))
    .expect("the fixture is committed");
    let given: String = sha2::Sha256::digest(&bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    // The premise: the decoded root does not encode to the file.
    let root = fixture_certificate(file);
    assert_ne!(x509_cert::der::Encode::to_der(&root).unwrap(), bytes);
    let output = run_path_root(file);
    expect_failure(
        &output,
        1,
        "invalid_key_usage",
        "Invalid key usage",
        Some("revocation"),
        Some("a CRL's issuer does not have the cRLSign key usage"),
    );
    let details = &output.json["results"][0]["error"]["details"];
    assert_eq!(details["extension"], "2.5.29.15");
    assert_eq!(details["certificate_sha256"], given.as_str());
}

#[test]
fn crl_from_a_root_without_key_usage_is_used() {
    let output = run_path_root("crl-root-no-key-usage.der");
    revocation_good(&output);
    // The case rests on the fixture having no KeyUsage at all.
    let chain = &output.json["results"][0]["signatures"][0]["path"];
    let root = &chain[chain.as_array().unwrap().len() - 1];
    assert_eq!(
        root["sha256"],
        "00c40f24d4621ba7c1ad851ee9ad628b7dfa05b11ccefccfa848edb84ce2e253"
    );
    let verification = verify_library(
        "good-path-basic.exe",
        &["crl-root-no-key-usage.der"],
        &["path-root.crl", "path-issuer.crl"],
        1_800_000_000,
    )
    .unwrap();
    let anchor = first_verified(&verification)
        .path()
        .unwrap()
        .anchor()
        .unwrap();
    assert_eq!(anchor.sha256(), root["sha256"]);
    assert!(matches!(anchor.key_usage(), Ok(None)));
    let report = certificate_report(anchor);
    assert_eq!(report["sha256"], root["sha256"]);
    assert!(report.get("key_usage").is_none());
    assert!(report.get("undecoded_extensions").is_none());
}

#[test]
fn crl_from_an_anchor_is_not_used_when_any_root_for_it_forbids_crl_sign() {
    // Two configured roots are one anchor (name and key); the one whose
    // KeyUsage omits cRLSign forbids the CRL whichever comes first (CRL-053).
    let without = fixture_certificate("crl-root-no-crl-sign.der").tbs_certificate;
    let bare = fixture_certificate("crl-root-no-key-usage.der").tbs_certificate;
    assert_eq!(without.subject, bare.subject);
    assert_eq!(
        without.subject_public_key_info,
        bare.subject_public_key_info
    );
    for root in [&without, &bare] {
        assert!(
            root.get::<x509_cert::ext::pkix::NameConstraints>()
                .unwrap()
                .is_none()
        );
    }
    use x509_cert::ext::pkix::{KeyUsage, KeyUsages};
    let (_, usage) = without.get::<KeyUsage>().unwrap().unwrap();
    assert!(!usage.0.contains(KeyUsages::CRLSign));
    assert!(bare.get::<KeyUsage>().unwrap().is_none());
    for roots in [
        ["crl-root-no-crl-sign.der", "crl-root-no-key-usage.der"],
        ["crl-root-no-key-usage.der", "crl-root-no-crl-sign.der"],
        ["path-root.der", "crl-root-malformed-key-usage.der"],
        ["crl-root-malformed-key-usage.der", "path-root.der"],
        // The same name spelled as a PrintableString: the same issuer of
        // the same CRLs (CRL-041), though the path ends at path-root.der.
        ["path-root.der", "crl-root-printable-no-crl-sign.der"],
        ["crl-root-printable-no-crl-sign.der", "path-root.der"],
    ] {
        let output = run_fixture(
            "good-path-basic.exe",
            &[
                "verify",
                "--no-system-roots",
                "--roots",
                &format!("fixtures/{}", roots[0]),
                "--roots",
                &format!("fixtures/{}", roots[1]),
                "--time",
                T,
                "--crl",
                "fixtures/path-root.crl",
                "--crl",
                "fixtures/path-issuer.crl",
            ],
        );
        expect_failure(
            &output,
            1,
            "invalid_key_usage",
            "Invalid key usage",
            Some("revocation"),
            Some("a CRL's issuer does not have the cRLSign key usage"),
        );
        let details = &output.json["results"][0]["error"]["details"];
        assert_eq!(
            details["affected_certificate"]["sha256"], PATH_ISSUER,
            "{roots:?}"
        );
        assert_eq!(details["crl"]["sha256"], PATH_ROOT_CRL, "{roots:?}");
    }
}

#[test]
fn crl_from_a_key_is_not_used_when_a_root_for_it_with_other_name_constraints_forbids_it() {
    // CRL-053: name constraints make another anchor to webpki, not another
    // key; a root for the same name and key that omits cRLSign forbids the
    // CRL in either order. The constrained root alone permits it.
    let run = |roots: &[&str]| {
        let mut args = vec!["verify", "--no-system-roots"];
        for root in roots {
            args.extend(["--roots", root]);
        }
        args.extend([
            "--time",
            T,
            "--crl",
            "fixtures/path-root.crl",
            "--crl",
            "fixtures/path-issuer.crl",
        ]);
        run_fixture("good-path-root-name.exe", &args)
    };
    revocation_good(&run(&["fixtures/path-root-constrained.der"]));
    let without = fixture_certificate("crl-root-no-crl-sign.der").tbs_certificate;
    let constrained = fixture_certificate("path-root-constrained.der").tbs_certificate;
    assert_eq!(without.subject, constrained.subject);
    assert_eq!(
        without.subject_public_key_info,
        constrained.subject_public_key_info
    );
    assert!(
        constrained
            .get::<x509_cert::ext::pkix::NameConstraints>()
            .unwrap()
            .is_some()
    );
    for roots in [
        [
            "fixtures/crl-root-no-crl-sign.der",
            "fixtures/path-root-constrained.der",
        ],
        [
            "fixtures/path-root-constrained.der",
            "fixtures/crl-root-no-crl-sign.der",
        ],
    ] {
        let output = run(&roots);
        expect_failure(
            &output,
            1,
            "invalid_key_usage",
            "Invalid key usage",
            Some("revocation"),
            Some("a CRL's issuer does not have the cRLSign key usage"),
        );
        let details = &output.json["results"][0]["error"]["details"];
        assert_eq!(
            details["affected_certificate"]["sha256"], PATH_ISSUER,
            "{roots:?}"
        );
    }
}

#[test]
fn crl_revocation_in_any_applicable_crl_wins_regardless_of_order() {
    for crls in [["good.crl", "revoked.crl"], ["revoked.crl", "good.crl"]] {
        let output = run_fixture(
            "good-countersignature.exe",
            &[
                "verify",
                "--no-system-roots",
                "--roots",
                "fixtures/root.der",
                "--crl",
                &format!("fixtures/{}", crls[0]),
                "--crl",
                &format!("fixtures/{}", crls[1]),
                "--time",
                T,
            ],
        );
        expect_failure(
            &output,
            1,
            "certificate_revoked",
            "Certificate revoked",
            Some("revocation"),
            None,
        );
    }
}

/// Verify a PATH-T001 chain input with the root CRL and these issuer CRLs, in order.
fn run_path_crls(input: &str, crls: &[&str]) -> Output {
    run_path_with("path-root.der", input, crls)
}

fn run_path_with(root: &str, input: &str, crls: &[&str]) -> Output {
    let crls: Vec<&str> = ["path-root.crl"]
        .into_iter()
        .chain(crls.iter().copied())
        .collect();
    run_path_exact(root, input, &crls)
}

/// Verify a PATH-T001 chain input with exactly these CRLs, in order.
fn run_path_exact(root: &str, input: &str, crls: &[&str]) -> Output {
    let mut args = vec![
        "verify".to_string(),
        "--no-system-roots".into(),
        "--roots".into(),
        format!("fixtures/{root}"),
        "--time".into(),
        T.into(),
    ];
    for crl in crls {
        args.extend(["--crl".into(), format!("fixtures/{crl}")]);
    }
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    run_fixture(input, &args)
}

/// The signer that lists distribution point A.
fn run_crl_dp(crls: &[&str]) -> Output {
    run_path_crls("crl-leaf-crl-dp.exe", crls)
}

fn revocation_failure(output: &Output, code: &str, title: &str) {
    expect_failure(output, 1, code, title, Some("revocation"), None);
}

fn revocation_good(output: &Output) {
    expect_success(output);
    status_good(output, "a PATH-T001 chain");
    let path = &output.json["results"][0]["signatures"][0]["path"];
    assert_eq!(path.as_array().unwrap().len(), 3);
}

#[test]
fn crl_scoped_to_the_listed_distribution_point_is_authoritative() {
    revocation_good(&run_crl_dp(&["crl-issuer-idp-match.crl"]));
    revocation_failure(
        &run_crl_dp(&["crl-issuer-idp-match-revoked.crl"]),
        "certificate_revoked",
        "Certificate revoked",
    );
}

#[test]
fn crl_scoped_to_another_distribution_point_leaves_status_unknown() {
    // The second URI differs from the listed point only in letter case.
    for crl in ["crl-issuer-idp-other.crl", "crl-issuer-idp-case.crl"] {
        unknown(&run_crl_dp(&[crl]));
    }
}

#[test]
fn crl_listing_by_a_non_authoritative_partition_alone_leaves_status_unknown() {
    // A listed serial counts only on a path where every certificate has an
    // authoritative CRL. A partition that is not authoritative for the signer
    // is not enough evidence on its own to call it revoked.
    unknown(&run_crl_dp(&["crl-issuer-idp-other-revoked.crl"]));
}

#[test]
fn crl_matching_partition_is_selected_whatever_the_crl_order() {
    let first = run_crl_dp(&["crl-issuer-idp-other.crl", "crl-issuer-idp-match.crl"]);
    let last = run_crl_dp(&["crl-issuer-idp-match.crl", "crl-issuer-idp-other.crl"]);
    revocation_good(&first);
    revocation_good(&last);
}

#[test]
fn crl_revocation_in_another_partition_of_the_issuer_does_not_count() {
    // The signer's own partition decides and does not list it. A partition
    // for another point does not cover the signer, so its entries are not
    // read, whatever the `--crl` order: OpenSSL gives such a CRL no scope
    // score and Bouncy Castle's processCRLB2 rejects it.
    for crls in [
        [
            "crl-issuer-idp-match.crl",
            "crl-issuer-idp-other-revoked.crl",
        ],
        [
            "crl-issuer-idp-other-revoked.crl",
            "crl-issuer-idp-match.crl",
        ],
    ] {
        revocation_good(&run_crl_dp(&crls));
    }
}

#[test]
fn crl_full_crl_covers_a_certificate_that_lists_a_distribution_point() {
    revocation_good(&run_crl_dp(&["path-issuer.crl"]));
    // The full CRL is authoritative even next to a non-matching partition.
    revocation_good(&run_crl_dp(&[
        "crl-issuer-idp-other.crl",
        "path-issuer.crl",
    ]));
}

#[test]
fn crl_partition_crl_is_rejected_for_a_signer_listing_no_distribution_point() {
    // The same matching-partition CRL, but the base PATH-T001 leaf lists no point.
    let output = run_path_crls("good-path-basic.exe", &["crl-issuer-idp-match.crl"]);
    revocation_failure(&output, "invalid_crl", "Invalid CRL");
    assert_eq!(
        output.json["results"][0]["error"]["details"]["reason"],
        "distribution_point_scope"
    );
}

fn unknown(output: &Output) {
    revocation_failure(output, "revocation_unknown", "Revocation status unknown");
}

#[test]
fn crl_scope_flag_with_a_named_point_restricts_the_signer_role() {
    // Both CRLs name the signer's listed point; only the role scope differs.
    revocation_good(&run_crl_dp(&["crl-issuer-idp-match-user.crl"]));
    unknown(&run_crl_dp(&["crl-issuer-idp-match-ca.crl"]));
}

#[test]
fn crl_scope_flag_with_a_named_point_restricts_the_issuer_role() {
    // The intermediate lists a point; the root CRLs name it with a role scope.
    let run = |root_crl: &str| {
        run_path_exact(
            "path-root.der",
            "crl-ca-crl-dp.exe",
            &[root_crl, "path-issuer.crl"],
        )
    };
    revocation_good(&run("crl-path-root-idp-ca.crl"));
    unknown(&run("crl-path-root-idp-user.crl"));
}

#[test]
fn crl_any_matching_uri_among_several_names_or_points_is_authoritative() {
    // The CRL's second name is the signer's listed point.
    revocation_good(&run_crl_dp(&["crl-issuer-idp-two-names.crl"]));
    // The CRL names the second name of the signer's second point.
    let multi = "crl-leaf-crl-dp-multi.exe";
    revocation_good(&run_path_crls(multi, &["crl-issuer-idp-second-point.crl"]));
    // A point the multi-point signer does not list.
    unknown(&run_path_crls(multi, &["crl-issuer-idp-match.crl"]));
}

#[test]
fn crl_a_partition_matched_by_any_name_form_decides_alone() {
    // CRL-010 (owner, CRL-T126): the same dNSName on both sides.
    revocation_good(&run_path_crls(
        "crl-leaf-crl-dp-dns.exe",
        &["crl-issuer-idp-dns.crl"],
    ));
    // The CRL names the directoryName that the signer's issuer-relative name
    // expands to, or that the signer names itself; or it names its point
    // relative to its issuer too (owner, CRL-T132).
    for signer in [
        "crl-leaf-crl-dp-relative.exe",
        "crl-leaf-crl-dp-dirname.exe",
    ] {
        for partition in [
            "crl-issuer-idp-relative-expanded.crl",
            "crl-issuer-idp-relative.crl",
        ] {
            revocation_good(&run_path_crls(signer, &[partition]));
        }
    }
    // CRL-009 and CRL-010 (owner, CRL-T126): a partition named after the
    // issuer decides for a certificate that lists no point and for one that
    // does, and one named after an issuerAltName entry for its certificate,
    // as OpenSSL's idp_check_issuer decides.
    revocation_good(&run_path_crls(
        "good-path-basic.exe",
        &["crl-issuer-idp-issuer-name.crl"],
    ));
    revocation_good(&run_crl_dp(&["crl-issuer-idp-issuer-name.crl"]));
    revocation_good(&run_path_crls(
        "crl-leaf-issuer-alt.exe",
        &["crl-issuer-idp-issuer-alt.crl"],
    ));
    // The issuerAltName partition is not the plain leaf's, which has none.
    let output = run_path_crls("good-path-basic.exe", &["crl-issuer-idp-issuer-alt.crl"]);
    revocation_failure(&output, "invalid_crl", "Invalid CRL");
    assert_eq!(
        output.json["results"][0]["error"]["details"]["reason"],
        "distribution_point_scope"
    );
}

/// The lower-case hex SHA-256 of a committed fixture, as the report names a CRL.
fn partition_sha256(name: &str) -> String {
    use sha2::Digest;
    let bytes = std::fs::read(format!(
        "{}/tests/fixtures/{name}",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap();
    sha2::Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

#[test]
fn crl_a_partition_listing_counts_on_any_name_rfc_5280_matches() {
    // CRL-010: each partition lists the signer and names its point in another
    // form than a URI it lists from a plain point; beside the full CRL, which
    // does not list it, the listing revokes in either order.
    for (signer, partition) in [
        (
            "crl-leaf-crl-dp-dirname.exe",
            "crl-issuer-idp-relative-expanded-revoked.crl",
        ),
        (
            "crl-leaf-crl-dp-dirname.exe",
            "crl-issuer-idp-relative-revoked.crl",
        ),
        (
            "crl-leaf-crl-dp-relative.exe",
            "crl-issuer-idp-relative-revoked.crl",
        ),
        (
            "crl-leaf-crl-dp-relative.exe",
            "crl-issuer-idp-relative-expanded-revoked.crl",
        ),
        ("crl-leaf-crl-dp-dns.exe", "crl-issuer-idp-dns-revoked.crl"),
        (
            "crl-leaf-crl-dp-reasons.exe",
            "crl-issuer-idp-match-revoked-forms.crl",
        ),
        (
            "crl-leaf-crl-dp-crl-issuer-self.exe",
            "crl-issuer-idp-match-revoked-forms.crl",
        ),
        (
            "good-path-basic.exe",
            "crl-issuer-idp-issuer-name-revoked.crl",
        ),
        (
            "crl-leaf-issuer-alt.exe",
            "crl-issuer-idp-issuer-alt-revoked.crl",
        ),
    ] {
        for crls in [
            [partition, "path-issuer.crl"],
            ["path-issuer.crl", partition],
        ] {
            let output = run_path_crls(signer, &crls);
            revocation_failure(&output, "certificate_revoked", "Certificate revoked");
            let named = output.json["results"][0]["error"]["details"]["crl"]["sha256"].clone();
            assert_eq!(named, partition_sha256(partition), "{signer} {crls:?}");
        }
    }
    // A point whose cRLIssuer names another issuer is not this CRL's.
    revocation_good(&run_path_crls(
        "crl-leaf-crl-dp-crl-issuer.exe",
        &["crl-issuer-idp-match-revoked-forms.crl", "path-issuer.crl"],
    ));
}

/// CRL-010 (owner, LIMIT-T018): a partition is matched with a certificate of
/// at most 16 issuer-relative points, as OpenSSL's `MAX_DP_NAMES` has it. One
/// more fails the certificate's revocation check, beside a full CRL in either
/// order too; a full CRL alone asks for no name, and without revocation
/// nothing is matched.
#[test]
fn crl_a_partition_is_not_matched_with_more_than_sixteen_relative_points() {
    let partition = "crl-issuer-idp-relative-expanded.crl";
    let (most, over) = (
        "crl-leaf-crl-dp-relative-16.exe",
        "crl-leaf-crl-dp-relative-17.exe",
    );
    for crls in [&[partition][..], &["path-issuer.crl", partition]] {
        revocation_good(&run_path_crls(most, crls));
    }
    for crls in [
        &[partition][..],
        &["path-issuer.crl", partition],
        &[partition, "path-issuer.crl"],
        // One that lists other signers.
        &["crl-issuer-idp-relative-expanded-revoked.crl"],
    ] {
        let output = run_path_crls(over, crls);
        revocation_failure(&output, "invalid_crl", "Invalid CRL");
        let error = &output.json["results"][0]["error"];
        assert_eq!(
            error["message"],
            "certificate cRLDistributionPoints has 17 points named relative to the CRL issuer, \
             more than the 16 that are matched with a CRL's distribution point"
        );
        let details = &error["details"];
        assert_eq!(details["reason"], "certificate_distribution_points");
        assert_eq!(details["relative_points"], 17);
        assert_eq!(details["limit"], 16);
        let named = if crls.len() == 1 { crls[0] } else { partition };
        assert_eq!(details["crl"]["sha256"], partition_sha256(named));
    }
    revocation_good(&run_path_crls(over, &["path-issuer.crl"]));
    let output = run_fixture(
        over,
        &[
            "verify",
            "--no-system-roots",
            "--roots",
            "fixtures/path-root.der",
            "--time",
            T,
            "--no-revocation",
        ],
    );
    assert_eq!(output.exit_code, 0, "{:?}", output.json);
}

/// CRL-010 (owner, CRL-T132): a partition that names its point relative to its
/// issuer revokes alone what it lists, and for a certificate its name does not
/// match it decides nothing, as one that names another point in full.
#[test]
fn crl_scoped_by_an_issuer_relative_name_is_used_for_its_point_alone() {
    for signer in [
        "crl-leaf-crl-dp-relative.exe",
        "crl-leaf-crl-dp-dirname.exe",
    ] {
        let partition = "crl-issuer-idp-relative-revoked.crl";
        let output = run_path_crls(signer, &[partition]);
        revocation_failure(&output, "certificate_revoked", "Certificate revoked");
        let named = &output.json["results"][0]["error"]["details"]["crl"]["sha256"];
        assert_eq!(*named, partition_sha256(partition), "{signer}");
    }
    for crl in [
        "crl-issuer-idp-relative.crl",
        "crl-issuer-idp-relative-expanded.crl",
    ] {
        // The signer lists another point.
        unknown(&run_crl_dp(&[crl]));
        // And one that lists none: CRL-009 names the scope.
        let output = run_path_crls("good-path-basic.exe", &[crl]);
        revocation_failure(&output, "invalid_crl", "Invalid CRL");
        assert_eq!(
            output.json["results"][0]["error"]["details"]["reason"],
            "distribution_point_scope"
        );
    }
}

/// CRL-010, CRL-013 (owner, CRL-T130): a partition whose name x509-cert does
/// not decode, a UniversalString or an x400Address, is matched by that name:
/// it clears the signer it covers, revokes what it lists, alone and beside a
/// full CRL in either order, and decides nothing for another; one whose name
/// is malformed decides nothing and its listing does not count.
#[test]
fn crl_scoped_by_a_name_x509_cert_does_not_decode_is_matched_by_it() {
    let full = "path-issuer.crl";
    for (signer, clears, revokes) in [
        (
            "good-path-basic.exe",
            "crl-issuer-idp-issuer-name-universal.crl",
            "crl-issuer-idp-issuer-name-universal-revoked.crl",
        ),
        (
            "crl-leaf-issuer-alt-x400.exe",
            "crl-issuer-idp-x400.crl",
            "crl-issuer-idp-x400-revoked.crl",
        ),
    ] {
        revocation_good(&run_path_crls(signer, &[clears]));
        for crls in [&[revokes][..], &[full, revokes], &[revokes, full]] {
            let output = run_path_crls(signer, crls);
            revocation_failure(&output, "certificate_revoked", "Certificate revoked");
            let named = &output.json["results"][0]["error"]["details"]["crl"]["sha256"];
            assert_eq!(*named, partition_sha256(revokes), "{signer}");
        }
    }
    // OpenSSL finds `Acme_CA` of a PrintableString and of a UTF8String equal,
    // where CRL-041 compares the first by its bytes: the listing counts.
    let output = run_path_crls(
        "crl-leaf-issuer-alt-underscore.exe",
        &[full, "crl-issuer-idp-underscore-revoked.crl"],
    );
    revocation_failure(&output, "certificate_revoked", "Certificate revoked");
    // So it takes the signer's point, which has reasons, for one the partition
    // names, and the issuerAltName does not decide past it.
    unknown(&run_path_crls(
        "crl-leaf-crl-dp-underscore-reasons.exe",
        &["crl-issuer-idp-underscore-and-issuer-alt.crl"],
    ));
    unknown(&run_crl_dp(&["crl-issuer-idp-x400.crl"]));
    revocation_good(&run_crl_dp(&["crl-issuer-idp-x400-and-listed.crl"]));
    let malformed = "crl-issuer-idp-issuer-name-universal-malformed-revoked.crl";
    revocation_good(&run_path_crls("good-path-basic.exe", &[full, malformed]));
    let output = run_path_crls("good-path-basic.exe", &[malformed]);
    revocation_failure(&output, "invalid_crl", "Invalid CRL");
}

/// CRL-010, CRL-041 (owner, CRL-T147): `Acme_CA` of a PrintableString and of a
/// UTF8String are one name to OpenSSL and two to CRL-041. A CRL that names the
/// signer's point or issuer so revokes what it lists, beside a clean CRL in
/// either order, and decides nothing; one of the same octets decides.
#[test]
fn crl_that_only_openssl_matches_by_name_revokes_and_never_decides() {
    let point = "crl-leaf-crl-dp-underscore.exe";
    let issued = "crl-underscore-issuer-leaf.exe";
    for (signer, clean, revokes) in [
        (
            point,
            "path-issuer.crl",
            "crl-issuer-idp-underscore-point-revoked.crl",
        ),
        (
            issued,
            "crl-underscore-issuer.crl",
            "crl-underscore-issuer-printable-revoked.crl",
        ),
    ] {
        revocation_good(&run_path_crls(signer, &[clean]));
        for crls in [[clean, revokes], [revokes, clean]] {
            let output = run_path_crls(signer, &crls);
            revocation_failure(&output, "certificate_revoked", "Certificate revoked");
            let named = &output.json["results"][0]["error"]["details"]["crl"]["sha256"];
            assert_eq!(*named, partition_sha256(revokes), "{signer}");
        }
        unknown(&run_path_crls(signer, &[revokes]));
    }
    unknown(&run_path_crls(
        issued,
        &["crl-underscore-issuer-printable.crl"],
    ));
    revocation_good(&run_path_crls(
        point,
        &["crl-issuer-idp-underscore-printable.crl"],
    ));
    // A point of some reasons that only OpenSSL matches limits the partition,
    // which names the issuer too, and no other CRL.
    let some = "crl-leaf-crl-dp-underscore-reasons-alone.exe";
    let partition = "crl-issuer-idp-underscore-and-issuer-name.crl";
    unknown(&run_path_crls(some, &[partition]));
    revocation_good(&run_path_crls(some, &[partition, "path-issuer.crl"]));
    // Too many points of a cRLIssuer that is the CRL's to OpenSSL alone.
    let output = run_path_crls(
        "crl-underscore-issuer-leaf-relative-17.exe",
        &[
            "crl-underscore-issuer-idp-match.crl",
            "crl-underscore-issuer.crl",
        ],
    );
    revocation_failure(&output, "invalid_crl", "Invalid CRL");
    let details = &output.json["results"][0]["error"]["details"];
    assert_eq!(details["reason"], "certificate_distribution_points");
}

/// CRL-013, CRL-010 (owner, PATH-T069): a partition that names the signer's
/// point beside a name that is no Unicode text decides nothing and its listing
/// does not count; an issuerAltName that holds one matches no partition.
#[test]
fn crl_scoped_beside_a_name_that_is_no_unicode_text_is_not_read() {
    let revoking = "crl-issuer-idp-match-name-not-utf8-revoked.crl";
    for alone in ["crl-issuer-idp-match-name-not-utf8.crl", revoking] {
        revocation_failure(&run_crl_dp(&[alone]), "invalid_crl", "Invalid CRL");
    }
    for crls in [["path-issuer.crl", revoking], [revoking, "path-issuer.crl"]] {
        revocation_good(&run_crl_dp(&crls));
    }
    let output = run_path_crls(
        "crl-leaf-issuer-alt-not-utf8.exe",
        &["crl-issuer-idp-issuer-alt.crl"],
    );
    revocation_failure(&output, "invalid_crl", "Invalid CRL");
}

#[test]
fn crl_certificate_point_with_reasons_or_crl_issuer_never_decides() {
    // A partition matched only through such a point covers some reasons, or
    // is an indirect CRL's (RFC 5280 6.3.3 (b)(1), (d)): it never decides
    // alone, even where its listing counts (CRL-010).
    // Each signer lists the URI that the partition CRL names.
    for signer in [
        "crl-leaf-crl-dp-reasons.exe",
        "crl-leaf-crl-dp-crl-issuer.exe",
        "crl-leaf-crl-dp-crl-issuer-self.exe",
    ] {
        unknown(&run_path_crls(signer, &["crl-issuer-idp-match.crl"]));
    }
}

/// CRL-014, CRL-066: a full CRL clears a signer whatever form its points have.
#[test]
fn crl_full_crl_covers_every_distribution_point_form() {
    for signer in [
        "crl-leaf-crl-dp-multi.exe",
        "crl-leaf-crl-dp-dns.exe",
        "crl-leaf-crl-dp-relative.exe",
        "crl-leaf-crl-dp-reasons.exe",
        "crl-leaf-crl-dp-crl-issuer.exe",
    ] {
        revocation_good(&run_path_crls(signer, &["path-issuer.crl"]));
    }
}

#[test]
fn crl_revoked_intermediate_is_rejected_whatever_the_crl_order() {
    let revoked = "crl-path-root-revoked-issuer.crl";
    for crls in [
        vec![revoked, "path-issuer.crl"],
        vec!["path-issuer.crl", revoked],
        vec!["path-root.crl", revoked, "path-issuer.crl"],
        vec![revoked, "path-root.crl", "path-issuer.crl"],
    ] {
        let output = run_path_exact("path-root.der", "good-path-basic.exe", &crls);
        revocation_failure(&output, "certificate_revoked", "Certificate revoked");
    }
}

/// Two candidate paths: the cross certificate under the other root, which
/// that root's CRL revokes, and the issuer under the root. Without the root's
/// CRL the revocation decides, as without retrieval nothing can complete the
/// second path, and the second path's gap is named for a CRL source; with
/// that CRL, the second path verifies.
#[test]
fn crl_a_revoked_path_names_what_another_path_still_lacks() {
    let run = |extra: &[&str]| {
        let mut args = vec![
            "verify",
            "--no-system-roots",
            "--roots",
            "fixtures/path-root.der",
            "--roots",
            "fixtures/path-other-root.der",
            "--time",
            T,
            "--crl",
            "fixtures/path-issuer.crl",
            "--crl",
            "fixtures/crl-path-other-root-revoked-cross.crl",
        ];
        args.extend_from_slice(extra);
        run_fixture("good-path-cross-first.exe", &args)
    };
    let output = run(&[]);
    revocation_failure(&output, "certificate_revoked", "Certificate revoked");
    let details = &output.json["results"][0]["error"]["details"];
    let missing = details["certificates_without_crl"].as_array().unwrap();
    assert_eq!(missing.len(), 1);
    assert_eq!(missing[0]["subject"], "CN=SEC-06 issuer");
    revocation_good(&run(&["--crl", "fixtures/path-root.crl"]));
}

/// The other path's cross certificate lacks keyCertSign, so a CRL for it could
/// not make it verify: the revocation on the first path decides, whether or
/// not the other path has a CRL.
#[test]
fn crl_a_revoked_path_decides_when_the_other_path_fails_key_usage() {
    let run = |extra: &[&str]| {
        let mut args = vec![
            "verify",
            "--no-system-roots",
            "--roots",
            "fixtures/path-root.der",
            "--roots",
            "fixtures/path-other-root.der",
            "--time",
            T,
            "--crl",
            "fixtures/path-issuer.crl",
            "--crl",
            "fixtures/crl-path-root-revoked-issuer.crl",
        ];
        args.extend_from_slice(extra);
        run_fixture("crl-path-cross-no-cert-sign.exe", &args)
    };
    for extra in [&[][..], &["--crl", "fixtures/path-other-root.crl"]] {
        let output = run(extra);
        revocation_failure(&output, "certificate_revoked", "Certificate revoked");
        assert!(
            output.json["results"][0]["error"]["details"]
                .get("certificates_without_crl")
                .is_none()
        );
    }
}

/// The issuer under the root has only an unusable root CRL (scoped to a
/// point it does not list); the cross path fails keyCertSign and lacks a
/// CRL. Only the path that could verify decides: its CRL failure is
/// reported, not an unknown status naming the blocked path's certificate.
#[test]
fn crl_an_unknown_status_ignores_a_path_failing_key_usage() {
    let output = run_fixture(
        "crl-path-cross-no-cert-sign.exe",
        &[
            "verify",
            "--no-system-roots",
            "--roots",
            "fixtures/path-root.der",
            "--roots",
            "fixtures/path-other-root.der",
            "--time",
            T,
            "--crl",
            "fixtures/path-issuer.crl",
            "--crl",
            "fixtures/crl-path-root-idp-ca.crl",
        ],
    );
    revocation_failure(&output, "invalid_crl", "Invalid CRL");
    assert_eq!(
        output.json["results"][0]["error"]["details"]["reason"],
        "distribution_point_scope"
    );
}

/// `good.crl`: thisUpdate and nextUpdate in seconds.
const CRL_THIS_UPDATE: u64 = 1_799_999_900;
const CRL_NEXT_UPDATE: u64 = 1_800_001_000;

/// An untimestamped signer, so the validation time is the pinned `--time`.
fn run_at(time: u64) -> Output {
    run_fixture(
        "good-pe64.exe",
        &[
            "verify",
            "--no-system-roots",
            "--roots",
            "fixtures/root.der",
            "--crl",
            "fixtures/good.crl",
            "--time",
            &time.to_string(),
        ],
    )
}

fn fresh_at(time: u64) {
    let output = run_at(time);
    expect_success(&output);
    let signature = &output.json["results"][0]["signatures"][0];
    assert!(signature.get("timestamp").is_none());
    assert_eq!(signature["time"]["at"], time);
    assert_eq!(signature["time"]["from"], "validation_time");
    status_good(&output, "good.crl");
}

fn stale_at(time: u64, code: &str, title: &str) {
    let output = run_at(time);
    revocation_failure(&output, code, title);
    let details = &output.json["results"][0]["error"]["details"];
    assert_eq!(details["validation_time"], time);
    assert_eq!(details["crl"]["this_update"], CRL_THIS_UPDATE);
    assert_eq!(details["crl"]["next_update"], CRL_NEXT_UPDATE);
}

#[test]
fn crl_this_update_is_an_inclusive_lower_bound() {
    stale_at(
        CRL_THIS_UPDATE - 1,
        "crl_not_yet_valid",
        "CRL not yet valid",
    );
    fresh_at(CRL_THIS_UPDATE);
}

#[test]
fn crl_next_update_is_an_exclusive_upper_bound() {
    fresh_at(CRL_NEXT_UPDATE - 1);
    stale_at(CRL_NEXT_UPDATE, "crl_expired", "CRL expired");
}

#[test]
fn crl_a_revocation_in_a_stale_crl_does_not_count_beside_a_fresh_one() {
    // The fresh CRL decides and does not list the signer. The expired one
    // does, but a listing counts only from a current CRL, as in OpenSSL and
    // Bouncy Castle: it may be a hold that was since released.
    let output = run_with("crl-root-expired-revoked.crl");
    expect_success(&output);
    status_good(&output, "crl-root-expired-revoked.crl");
    // Alone, the stale CRL is not usable evidence: expired, not revoked.
    let output = run_alone("crl-root-expired-revoked.crl");
    revocation_failure(&output, "crl_expired", "CRL expired");
}

#[test]
fn crl_a_revocation_in_a_superseded_crl_does_not_count_beside_a_newer_one() {
    // Both CRLs are within their validity, but good.crl is newer and does
    // not list the signer: the newest usable CRL decides, as OpenSSL prefers
    // the latest lastUpdate, so the older listing may be a released hold.
    let output = run_with("crl-root-superseded-revoked.crl");
    expect_success(&output);
    status_good(&output, "crl-root-superseded-revoked.crl");
    // Alone it is the newest usable CRL, and its listing revokes.
    let output = run_alone("crl-root-superseded-revoked.crl");
    revocation_failure(&output, "certificate_revoked", "Certificate revoked");
}

#[test]
fn crl_a_revocation_in_a_role_partition_without_a_point_counts() {
    // A user-certificate partition with no distribution point name is in
    // scope for the signer in OpenSSL (`crl_crldp_check`) and Bouncy Castle
    // (processCRLB2), so its listing counts beside the full good.crl.
    let output = run_with("crl-root-idp-user-certs-revoked.crl");
    revocation_failure(&output, "certificate_revoked", "Certificate revoked");
    // Alone it decides, for its role (CRL-006).
    let output = run_alone("crl-root-idp-user-certs-revoked.crl");
    revocation_failure(&output, "certificate_revoked", "Certificate revoked");
    let output = run_alone("crl-root-idp-user-certs.crl");
    expect_success(&output);
    status_good(&output, "crl-root-idp-user-certs.crl");
    let output = run_alone("crl-root-idp-ca-certs.crl");
    revocation_failure(&output, "revocation_unknown", "Revocation status unknown");
}

#[test]
fn crl_an_expired_partition_for_another_point_does_not_decide_the_signer() {
    // Not authoritative for the signer, so its age is irrelevant: the status
    // is unknown and the signer is named, not crl_expired.
    let output = run_crl_dp(&["path-root.crl", "crl-issuer-idp-other-expired.crl"]);
    revocation_failure(&output, "revocation_unknown", "Revocation status unknown");
    let missing = &output.json["results"][0]["error"]["details"]["certificates_without_crl"];
    assert_eq!(missing.as_array().unwrap().len(), 1);
    assert_eq!(
        missing[0]["sha256"],
        "53af4ab427625a14a3f148cb35f101dd2c79725123085d301dec3df57dc419a1"
    );
}

#[test]
fn crl_a_listing_in_an_authenticated_crl_counts_even_with_a_malformed_aki() {
    // The root signed it, so its listing of the signer counts beside good.crl,
    // although its authorityKeyIdentifier cannot be decoded.
    let output = run_with("crl-root-malformed-aki-revoked.crl");
    revocation_failure(&output, "certificate_revoked", "Certificate revoked");
}

/// CRL-005: the root signed each CRL, so one whose authorityKeyIdentifier has a
/// field the decoder drops is used, alone, to clear and to revoke; one whose
/// identifier does not decode decides nothing alone, whatever it lists.
#[test]
fn crl_005_a_crl_whose_aki_has_a_dropped_field_is_used() {
    for tags in ["1-0-2", "1-0", "0-0", "1-1-2"] {
        let output = run_alone(&format!("crl-root-aki-fields-{tags}.crl"));
        expect_success(&output);
        let result = &output.json["results"][0];
        assert_eq!(result["policy"]["revocation"], "crl", "{tags}");
        assert_eq!(result["signatures"][0]["verified"], true, "{tags}");
        let output = run_alone(&format!("crl-root-aki-fields-{tags}-revoked.crl"));
        revocation_failure(&output, "certificate_revoked", "Certificate revoked");
    }
    for crl in [
        "crl-root-aki-fields-1-2-0.crl",
        "crl-root-aki-fields-1-2-0-revoked.crl",
        "crl-root-aki-fields-0-1-2-2.crl",
        "crl-root-aki-fields-0-1-2-2-revoked.crl",
        "crl-root-malformed-aki.crl",
        "crl-root-malformed-aki-revoked.crl",
    ] {
        let output = run_alone(crl);
        revocation_failure(&output, "invalid_crl", "Invalid CRL");
        let details = &output.json["results"][0]["error"]["details"];
        assert_eq!(
            details["reason"], "malformed_authority_key_identifier",
            "{crl}"
        );
    }
}

/// CRL-T004: a self-issued key rollover. The chain verifies without
/// revocation. With CRLs that carry no authorityKeyIdentifier nothing tells
/// the two same-name issuers' CRLs apart: OpenSSL and BoringSSL reject (CRL
/// signature failure), Bouncy Castle accepts, and rssig rejects (fails
/// closed) in either `--crl` order. With CRLs that each name their issuer's
/// key all three accept, and so does rssig.
#[test]
fn a_self_issued_rollover_path_needs_key_identified_crls() {
    let run = |extra: &[&str]| {
        let mut args = vec![
            "verify",
            "--no-system-roots",
            "--roots",
            "fixtures/path-root.der",
            "--time",
            T,
        ];
        args.extend_from_slice(extra);
        run_fixture("good-path-self-issued-rollover.exe", &args)
    };
    expect_success(&run(&["--no-revocation"]));
    for crls in [
        ["fixtures/path-root.crl", "fixtures/path-rollover.crl"],
        ["fixtures/path-rollover.crl", "fixtures/path-root.crl"],
    ] {
        let output = run(&["--crl", crls[0], "--crl", crls[1]]);
        assert_eq!(output.exit_code, 1);
        let error = &output.json["results"][0]["error"];
        assert_eq!(error["code"], "certificate_chain_invalid");
        assert_eq!(error["details"]["reason"], "ambiguous_issuer_keys");
    }
    for crls in [
        [
            "fixtures/path-root-akid.crl",
            "fixtures/path-rollover-akid.crl",
        ],
        [
            "fixtures/path-rollover-akid.crl",
            "fixtures/path-root-akid.crl",
        ],
    ] {
        let output = run(&["--crl", crls[0], "--crl", crls[1]]);
        expect_success(&output);
        let policy = &output.json["results"][0]["policy"];
        assert_eq!(policy["revocation"], "crl");
        assert_eq!(policy["trust"], "roots");
        assert_eq!(output.json["results"][0]["signatures"][0]["verified"], true);
    }
    // The rollover certificate itself is still checked: revoked by the root
    // key's CRL, it rejects the path.
    let output = run(&[
        "--crl",
        "fixtures/path-root-akid-revoked-rollover.crl",
        "--crl",
        "fixtures/path-rollover-akid.crl",
    ]);
    revocation_failure(&output, "certificate_revoked", "Certificate revoked");
}

/// Every order of `items`.
fn permutations<'a>(items: &[&'a str]) -> Vec<Vec<&'a str>> {
    if items.len() <= 1 {
        return vec![items.to_vec()];
    }
    let mut all = Vec::new();
    for (position, first) in items.iter().enumerate() {
        let mut rest = items.to_vec();
        rest.remove(position);
        for mut tail in permutations(&rest) {
            tail.insert(0, first);
            all.push(tail);
        }
    }
    all
}

/// CRL-058 (CRL-T101): usable CRLs of one issuer with one thisUpdate are
/// equally new, and the deciding one does not depend on the order of the
/// `--crl` arguments. On the rollover path `path-rollover.crl` names no key
/// and `path-rollover-akid.crl` names the rollover key, both signed by it and
/// both from the same instant, so they tie: the one that names no key
/// decides and the path is `ambiguous_issuer_keys` in every order, where the
/// first loaded used to decide (accepted with the identified CRL first).
#[test]
fn crl_058_equally_new_crls_decide_the_rollover_whatever_their_order() {
    let crls = [
        "fixtures/path-root-akid.crl",
        "fixtures/path-rollover-akid.crl",
        "fixtures/path-rollover.crl",
    ];
    let orders = permutations(&crls);
    assert_eq!(orders.len(), 6);
    for order in orders {
        let mut args = vec![
            "verify",
            "--no-system-roots",
            "--roots",
            "fixtures/path-root.der",
            "--time",
            T,
        ];
        for crl in &order {
            args.extend(["--crl", crl]);
        }
        let output = run_fixture("good-path-self-issued-rollover.exe", &args);
        assert_eq!(output.exit_code, 1, "{order:?}");
        let error = &output.json["results"][0]["error"];
        assert_eq!(error["code"], "certificate_chain_invalid", "{order:?}");
        assert_eq!(
            error["details"]["reason"], "ambiguous_issuer_keys",
            "{order:?}"
        );
    }
    // The assumption the cases rest on: the three CRLs are as new as each
    // other, so the first loaded is all that used to tell them apart.
    let this_update = |crl: &str| {
        let bytes = std::fs::read(format!("{}/tests/{crl}", env!("CARGO_MANIFEST_DIR"))).unwrap();
        let list =
            <x509_cert::crl::CertificateList as x509_cert::der::Decode>::from_der(&bytes).unwrap();
        list.tbs_cert_list.this_update.to_unix_duration()
    };
    assert_eq!(this_update(crls[0]), this_update(crls[1]));
    assert_eq!(this_update(crls[1]), this_update(crls[2]));
}

/// CRL-059 (CRL-T101): the warning `decided_without_next_update` names the same CRL in
/// every order of equally new usable CRLs. `crl-root-no-next-update.crl`,
/// `good.crl` and `crl-root-no-next-update-aki.crl` share one thisUpdate (the
/// test checks it): the one without nextUpdate and without a key identifier
/// decides. That the key preference (CRL-058) and the nextUpdate preference
/// beat the byte order, and what `details.crl` names, are the engine unit
/// tests' (`the_tie_prefers_no_key_then_no_next_update_before_the_smaller_bytes`,
/// `equally_new_remove_from_crl_listings_name_the_smallest`).
#[test]
fn crl_059_equally_new_crls_are_named_whatever_their_order() {
    let crls = [
        "fixtures/good.crl",
        "fixtures/crl-root-no-next-update.crl",
        "fixtures/crl-root-no-next-update-aki.crl",
    ];
    // crl-root-no-next-update.crl.
    let expected = "b18bf50e2256110b49cdea57a855b1df21ca98f56d8bf0bd91ea85b9e7aef38e";
    for order in permutations(&crls) {
        let mut args = vec![
            "verify",
            "--no-system-roots",
            "--roots",
            "fixtures/root.der",
        ];
        for crl in &order {
            args.extend(["--crl", crl]);
        }
        args.extend(["--time", T]);
        let output = run_fixture("good-pe64.exe", &args);
        expect_success(&output);
        // The assumption the case rests on: one thisUpdate for all three,
        // read of the CRLs the library's result holds.
        let verification = verify_library_as("good-pe64.exe", &args).unwrap();
        let reported = verification.crls();
        assert_eq!(reported.len(), 3, "{order:?}");
        assert!(
            reported
                .iter()
                .all(|crl| crl.this_update() == reported[0].this_update()),
            "{order:?}"
        );
        let named = decided_without_next_update(&output);
        assert_eq!(named.len(), 1, "{order:?}");
        assert_eq!(named[0].1, expected, "{order:?}");
    }
}

/// CRL-T001: two configured roots with one key and name may carry different
/// subjectKeyIdentifiers. A CRL signed by another key that names one of them
/// is forged for that anchor, whichever root is listed first; naming an
/// identifier no configured root carries, it is another issuer's CRL and is
/// set aside without a failure.
#[test]
fn crl_a_same_key_roots_identifier_makes_a_crl_forged_not_set_aside() {
    let run = |roots: &[&str]| {
        let mut args = vec!["verify", "--no-system-roots"];
        for root in roots {
            args.extend(["--roots", root]);
        }
        args.extend([
            "--time",
            T,
            "--crl",
            "fixtures/crl-root-forged-other-ski.crl",
        ]);
        run_fixture("good-countersignature.exe", &args)
    };
    let alone = run(&["fixtures/root.der"]);
    assert_eq!(
        alone.json["results"][0]["error"]["code"],
        "revocation_unknown"
    );
    assert!(
        alone.json["results"][0]["error"]["details"]
            .get("unusable_crl")
            .is_none()
    );
    for roots in [
        ["fixtures/root.der", "fixtures/crl-root-other-ski.der"],
        ["fixtures/crl-root-other-ski.der", "fixtures/root.der"],
    ] {
        let output = run(&roots);
        let error = &output.json["results"][0]["error"];
        assert_eq!(error["code"], "revocation_unknown");
        assert_eq!(
            error["details"]["unusable_crl"]["code"],
            "invalid_crl_signature"
        );
    }
}

/// PR #64, CRL-T098: a root CRL without nextUpdate that lists the signer
/// revokes alone, as in OpenSSL, BoringSSL and Bouncy Castle, unless a newer
/// CRL of the root leaves the signer out, which then decides and clears it;
/// an older one does not. Run on `good-pe64.exe`, which has no timestamp, so
/// the signer is checked first.
#[test]
fn crl_a_crl_without_next_update_revokes_unless_a_newer_crl_clears_it() {
    let run = |crls: &[&str]| {
        let mut args = vec![
            "verify".to_owned(),
            "--no-system-roots".to_owned(),
            "--roots".to_owned(),
            "fixtures/root.der".to_owned(),
            "--time".to_owned(),
            T.to_owned(),
        ];
        for crl in crls {
            args.extend(["--crl".to_owned(), format!("fixtures/{crl}")]);
        }
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        run_fixture("good-pe64.exe", &args)
    };
    let alone = run(&["crl-root-no-next-update-revoked.crl"]);
    assert_eq!(alone.exit_code, 1);
    assert_eq!(
        alone.json["results"][0]["error"]["code"],
        "certificate_revoked"
    );
    // The error names the CRL, without the nextUpdate it lacks (CRL-002).
    let named = &alone.json["results"][0]["error"]["details"]["crl"];
    assert_eq!(
        named["sha256"],
        fixture_sha256("crl-root-no-next-update-revoked.crl")
    );
    assert!(named["this_update"].is_i64() && named.get("next_update").is_none());
    let older = run(&[
        "crl-root-no-next-update-revoked.crl",
        "crl-root-no-next-update.crl",
    ]);
    assert_eq!(
        older.json["results"][0]["error"]["code"],
        "certificate_revoked"
    );
    let cleared = run(&[
        "crl-root-no-next-update-revoked.crl",
        "crl-root-no-next-update-newer.crl",
    ]);
    expect_success(&cleared);
    status_good(&cleared, "the newer CRL");
    // The second CRL supplied decided.
    assert_eq!(
        decided_without_next_update(&cleared)[0].1,
        fixture_sha256("crl-root-no-next-update-newer.crl")
    );
}

/// CRL-041, CRL-T127: a clean CRL of the intermediate's key naming the
/// intermediate "Zoë intermediate" byte for byte decides its signer's status;
/// one naming it in another case of a non-ASCII letter, or with a no-break
/// space for its space, names another issuer, as OpenSSL and Bouncy Castle
/// read it, so the status is unknown.
#[test]
fn crl_an_issuer_name_differing_only_beyond_ascii_matches_nothing() {
    for (crl, good) in [
        ("fixtures/crl-issuer-name-case-clean.crl", true),
        ("fixtures/crl-issuer-name-unicode-case-clean.crl", false),
        ("fixtures/crl-issuer-name-unicode-space-clean.crl", false),
    ] {
        let output = run_fixture(
            "good-issuer-name-unicode.exe",
            &[
                "verify",
                "--no-system-roots",
                "--roots",
                "fixtures/root.der",
                "--crl",
                "fixtures/good.crl",
                "--crl",
                crl,
                "--time",
                T,
            ],
        );
        if good {
            assert_eq!(output.exit_code, 0, "{crl}");
            status_good(&output, crl);
        } else {
            assert_eq!(output.exit_code, 1, "{crl}");
            let error = &output.json["results"][0]["error"];
            assert_eq!(error["code"], "revocation_unknown", "{crl}");
            assert_eq!(error["stage"], "revocation", "{crl}");
        }
    }
}

/// CRL-T127: every comparison of names CRL-041's rule decides keeps apart two
/// names that differ only beyond ASCII (here a trailing no-break space,
/// U+00A0), as OpenSSL's `X509_NAME_cmp` does: CRL-008's two path issuers,
/// CRL-053's same-key root, CRL-010's partition scope and the
/// authorityKeyIdentifier's authorityCertIssuer.
#[test]
fn crl_names_that_differ_beyond_ascii_are_other_issuers() {
    let verify = |input: &str, roots: &[&str], crls: &[&str]| {
        let mut args = vec!["verify", "--no-system-roots", "--time", T];
        for root in roots {
            args.extend(["--roots", root]);
        }
        for crl in crls {
            args.extend(["--crl", crl]);
        }
        run_fixture(input, &args)
    };
    for (input, roots, crls) in [
        (
            "good-path-rollover-subject-nbsp.exe",
            &["fixtures/path-root.der"][..],
            &["fixtures/path-root.crl", "fixtures/path-rollover-nbsp.crl"][..],
        ),
        (
            "good-path-basic.exe",
            &[
                "fixtures/path-root.der",
                "fixtures/crl-root-nbsp-no-crl-sign.der",
            ][..],
            &["fixtures/path-root.crl", "fixtures/path-issuer.crl"][..],
        ),
        (
            "crl-leaf-crl-dp-dirname.exe",
            &["fixtures/path-root.der"][..],
            &[
                "fixtures/path-root.crl",
                "fixtures/path-issuer.crl",
                "fixtures/crl-issuer-idp-dirname-nbsp-revoked.crl",
            ][..],
        ),
    ] {
        let output = verify(input, roots, crls);
        assert_eq!(output.exit_code, 0, "{input} {crls:?}");
        assert_eq!(output.json["ok"], true, "{input}");
    }
    // The CRL that names the root's certificate under another name claims no
    // issuer: alone it is set aside (status unknown), not forged.
    let output = verify(
        "good-countersignature.exe",
        &["fixtures/root.der"],
        &["fixtures/crl-root-forged-issuer-case-naming-nbsp-root-cert.crl"],
    );
    assert_eq!(output.exit_code, 1);
    let error = &output.json["results"][0]["error"];
    assert_eq!(error["code"], "revocation_unknown");
    assert!(error["details"].get("unusable_crl").is_none());
}

/// CRL-T004, CRL-041: a CRL whose issuer is the root's name in another string
/// type, ASCII case or ASCII spacing is matched by CRL-041's comparison and
/// authenticated by its signature, so the root's status is good.
#[test]
fn crl_an_issuer_name_matches_by_openssls_comparison() {
    for crl in [
        "fixtures/crl-root-issuer-printable.crl",
        "fixtures/crl-root-issuer-case-space.crl",
        "fixtures/crl-root-issuer-bmp.crl",
        "fixtures/crl-root-issuer-teletex.crl",
    ] {
        let output = run_fixture(
            "good-countersignature.exe",
            &[
                "verify",
                "--no-system-roots",
                "--roots",
                "fixtures/root.der",
                "--time",
                T,
                "--crl",
                crl,
            ],
        );
        assert_eq!(output.json["ok"], true, "{crl}");
        status_good(&output, crl);
    }
}

/// CRL-041: a BMPString issuer is compared by its text, so one letter
/// different is another name and no CRL applies.
#[test]
fn crl_a_bmp_string_issuer_with_other_text_does_not_match() {
    let output = run_alone("crl-root-issuer-bmp-other-text.crl");
    let error = &output.json["results"][0]["error"];
    assert_eq!(error["code"], "revocation_unknown");
    assert_eq!(error["stage"], "revocation");
}

/// CRL-T004, CRL-042: an issuer certificate with no subjectKeyIdentifier, or one
/// that does not parse, cannot disprove a CRL's key, so a CRL signed by
/// another key that names one is forged, where a root with an identifier sets
/// it aside.
#[test]
fn crl_an_issuer_without_a_usable_key_identifier_cannot_disprove_another_keys_crl() {
    for root in [
        "fixtures/crl-root-no-ski.der",
        "fixtures/crl-root-malformed-ski.der",
    ] {
        let output = run_fixture(
            "good-countersignature.exe",
            &[
                "verify",
                "--no-system-roots",
                "--roots",
                root,
                "--time",
                T,
                "--crl",
                "fixtures/crl-root-forged-other-ski.crl",
            ],
        );
        let error = &output.json["results"][0]["error"];
        assert_eq!(error["code"], "revocation_unknown", "{root}");
        assert_eq!(error["stage"], "revocation", "{root}");
        assert_eq!(
            error["details"]["unusable_crl"]["code"], "invalid_crl_signature",
            "{root}"
        );
    }
}

/// CRL-T004, CRL-043 and CRL-044: a CRL signed by another key whose authorityKeyIdentifier
/// names another serial or issuer than the root's is another certificate's CRL
/// and is set aside, not forged; one the root signed verifies whatever its
/// authorityKeyIdentifier names.
#[test]
fn crl_naming_another_certificate_by_issuer_and_serial_is_set_aside_when_it_fails() {
    for crl in [
        "crl-root-forged-aki-other-serial.crl",
        "crl-root-forged-aki-other-issuer.crl",
    ] {
        let output = run_alone(crl);
        let error = &output.json["results"][0]["error"];
        assert_eq!(error["code"], "revocation_unknown", "{crl}");
        assert_eq!(error["stage"], "revocation", "{crl}");
        assert!(error["details"].get("unusable_crl").is_none(), "{crl}");
    }
    let signed = run_alone("crl-root-signed-aki-other-serial.crl");
    assert_eq!(signed.json["ok"], true);
    status_good(&signed, "crl-root-signed-aki-other-serial.crl");
}

/// CRL-T004, CRL-041: a CRL whose issuer equals the root's name only under
/// CRL-041's comparison (another ASCII case) and that fails under the root's
/// key is another CA's and is set aside, not forged, so it cannot block
/// retrieval (CRL-018) or name a forged CRL in the result.
#[test]
fn crl_a_failed_crl_matching_only_by_name_comparison_is_set_aside() {
    let output = run_alone("crl-root-forged-issuer-case.crl");
    let error = &output.json["results"][0]["error"];
    assert_eq!(error["code"], "revocation_unknown");
    assert_eq!(error["stage"], "revocation");
    assert!(error["details"].get("unusable_crl").is_none());
    // One whose authorityKeyIdentifier names the root's own key claims the
    // root, so it stays forged whatever its spelling.
    let claiming = run_alone("crl-root-forged-issuer-case-naming-root-key.crl");
    assert_eq!(
        claiming.json["results"][0]["error"]["code"],
        "invalid_crl_signature"
    );
    // So does one naming a key that a root without a subjectKeyIdentifier
    // cannot disprove (CRL-042).
    let undisprovable = run_fixture(
        "good-countersignature.exe",
        &[
            "verify",
            "--no-system-roots",
            "--roots",
            "fixtures/crl-root-no-ski.der",
            "--time",
            T,
            "--crl",
            "fixtures/crl-root-forged-issuer-case-naming-root-key.crl",
        ],
    );
    assert_eq!(
        undisprovable.json["results"][0]["error"]["code"],
        "invalid_crl_signature"
    );
}

/// CRL-T004, CRL-008: a rollover CRL that spells its issuer as a PrintableString
/// cannot escape the rule for issuers of one name with different keys whose
/// CRLs name no key, in either order of the CRLs.
#[test]
fn crl_a_differently_encoded_rollover_crl_is_still_ambiguous() {
    for crls in [
        [
            "fixtures/path-root.crl",
            "fixtures/path-rollover-printable.crl",
        ],
        [
            "fixtures/path-rollover-printable.crl",
            "fixtures/path-root.crl",
        ],
    ] {
        let output = run_fixture(
            "good-path-self-issued-rollover.exe",
            &[
                "verify",
                "--no-system-roots",
                "--roots",
                "fixtures/path-root.der",
                "--time",
                T,
                "--crl",
                crls[0],
                "--crl",
                crls[1],
            ],
        );
        let error = &output.json["results"][0]["error"];
        assert_eq!(error["code"], "certificate_chain_invalid", "{crls:?}");
        assert_eq!(
            error["details"]["reason"], "ambiguous_issuer_keys",
            "{crls:?}"
        );
    }
}

/// One CRL entry extension: its OID, criticality and value.
type EntryExtension = (String, bool, Vec<u8>);

/// Each entry of `crl` as its serial's bytes and its extensions.
fn entries(crl: &x509_cert::crl::CertificateList) -> Vec<(Vec<u8>, Vec<EntryExtension>)> {
    crl.tbs_cert_list
        .revoked_certificates
        .iter()
        .flatten()
        .map(|entry| {
            let extensions = entry
                .crl_entry_extensions
                .iter()
                .flatten()
                .map(|e| {
                    (
                        e.extn_id.to_string(),
                        e.critical,
                        e.extn_value.as_bytes().to_vec(),
                    )
                })
                .collect();
            (entry.serial_number.as_bytes().to_vec(), extensions)
        })
        .collect()
}

/// A reasonCode removeFromCRL (8) entry extension, critical or not.
fn remove_from_crl(critical: bool) -> EntryExtension {
    ("2.5.29.21".into(), critical, vec![0x0a, 1, 8])
}

fn run_pe64(crls: &[&str]) -> Output {
    let mut arguments = vec![
        "verify",
        "--no-system-roots",
        "--roots",
        "fixtures/root.der",
        "--time",
        T,
    ];
    let paths: Vec<String> = crls.iter().map(|crl| format!("fixtures/{crl}")).collect();
    for path in &paths {
        arguments.extend(["--crl", path.as_str()]);
    }
    run_fixture("good-pe64.exe", &arguments)
}

/// CRL-086 (CRL-T078): a usable CRL that lists the signer only with
/// reasonCode removeFromCRL releases it when it is the only usable CRL, as
/// OpenSSL's cert_crl and Bouncy Castle's step (k) do. Beside another usable
/// CRL, listing the signer or not, its listing still counts (CRL-T022), and
/// a removeFromCRL entry for another serial releases nothing.
#[test]
fn crl_016_a_remove_from_crl_listing_releases_only_when_its_crl_alone_decides() {
    let signer = vec![2u8];
    // The cases rest on the fixtures: the removeFromCRL CRL lists only the
    // signer, only as removeFromCRL, and is newer than both CRLs beside it,
    // so the newest CRL would decide (CRL-016) were it not for CRL-T022.
    // Each variant differs from it only as its case says.
    let removed = fixture_crl("crl-root-remove-from-crl.crl");
    assert_eq!(
        entries(&removed),
        [(signer.clone(), vec![remove_from_crl(false)])]
    );
    let times = |crl: &x509_cert::crl::CertificateList| {
        (
            crl.tbs_cert_list.this_update.to_unix_duration(),
            crl.tbs_cert_list
                .next_update
                .map(|next| next.to_unix_duration()),
        )
    };
    for beside in ["good.crl", "revoked.crl"] {
        let beside = fixture_crl(beside);
        assert!(times(&removed).0 > times(&beside).0);
        assert!(beside.tbs_cert_list.next_update.is_some());
    }
    assert_eq!(entries(&fixture_crl("good.crl")), []);
    assert_eq!(
        entries(&fixture_crl("revoked.crl")),
        [(signer.clone(), vec![])]
    );
    let variant = |name: &str| {
        let crl = fixture_crl(name);
        assert_eq!(times(&crl), times(&removed), "{name}");
        entries(&crl)
    };
    assert_eq!(
        variant("crl-root-remove-from-crl-other-serial-revoked.crl"),
        [
            (signer.clone(), vec![]),
            (vec![3u8], vec![remove_from_crl(false)])
        ]
    );
    assert_eq!(
        variant("crl-root-remove-from-crl-critical.crl"),
        [(signer.clone(), vec![remove_from_crl(true)])]
    );
    let beside_critical = variant("crl-root-remove-from-crl-beside-critical-entry.crl");
    assert_eq!(beside_critical.len(), 2);
    assert_eq!(
        beside_critical[0],
        (signer.clone(), vec![remove_from_crl(false)])
    );
    assert_eq!(beside_critical[1].0, [3u8]);
    assert!(matches!(
        beside_critical[1].1.as_slice(),
        [(oid, true, _)] if oid == "2.5.29.24"
    ));
    assert_eq!(
        variant("crl-root-issuer-case-space-remove-from-crl.crl"),
        [(signer.clone(), vec![remove_from_crl(false)])]
    );

    // Alone: released, and the CRL reported is the one that lists the signer.
    let listing = fixture_crl("crl-root-remove-from-crl.crl");
    assert_eq!(
        entries(&listing),
        [(
            vec![2],
            vec![("2.5.29.21".to_owned(), false, vec![0x0a, 1, 8])]
        )]
    );
    let alone = run_pe64(&["crl-root-remove-from-crl.crl"]);
    expect_success(&alone);
    status_good(&alone, "crl-root-remove-from-crl.crl");
    let held = verify_library(
        "good-pe64.exe",
        &["root.der"],
        &["crl-root-remove-from-crl.crl"],
        1_800_000_000,
    )
    .unwrap();
    assert_eq!(first_verified(&held).signer().serial_number(), "02");
    let reported = held.crls();
    assert_eq!(reported.len(), 1);
    assert_eq!(
        reported[0].sha256(),
        fixture_sha256("crl-root-remove-from-crl.crl")
    );

    // The same CRL under the root's name in another ASCII case and spacing,
    // which CRL-041 matches and webpki does not: released too.
    let loose = fixture_crl("crl-root-issuer-case-space-remove-from-crl.crl");
    assert_ne!(loose.tbs_cert_list.issuer, removed.tbs_cert_list.issuer);
    expect_success(&run_pe64(&[
        "crl-root-issuer-case-space-remove-from-crl.crl",
    ]));

    // Beside another usable CRL, in either order: still revoked.
    for beside in ["revoked.crl", "good.crl"] {
        for crls in [
            [beside, "crl-root-remove-from-crl.crl"],
            ["crl-root-remove-from-crl.crl", beside],
        ] {
            expect_failure(
                &run_pe64(&crls),
                1,
                "certificate_revoked",
                "Certificate revoked",
                Some("revocation"),
                None,
            );
        }
    }

    // A critical removeFromCRL reasonCode, or a critical extension on
    // another entry, does not release: OpenSSL fails such a CRL.
    for crl in [
        "crl-root-remove-from-crl-critical.crl",
        "crl-root-remove-from-crl-beside-critical-entry.crl",
    ] {
        expect_failure(
            &run_pe64(&[crl]),
            1,
            "certificate_revoked",
            "Certificate revoked",
            Some("revocation"),
            None,
        );
    }

    // A removeFromCRL entry for another serial: the signer stays revoked.
    expect_failure(
        &run_pe64(&["crl-root-remove-from-crl-other-serial-revoked.crl"]),
        1,
        "certificate_revoked",
        "Certificate revoked",
        Some("revocation"),
        None,
    );
}

/// CRL-086, CRL-002 (CRL-T078, CRL-T098): a CRL without nextUpdate is usable,
/// so alone its listing that releases as CRL-086 defines releases the signer,
/// as the same CRL with nextUpdate would; a critical removeFromCRL does not
/// release, so it revokes.
#[test]
fn crl_016_a_remove_from_crl_listing_without_next_update_releases_unless_critical() {
    let signer = vec![2u8];
    for (name, critical) in [
        ("crl-root-no-next-update-remove-from-crl.crl", false),
        ("crl-root-no-next-update-remove-from-crl-critical.crl", true),
    ] {
        let crl = fixture_crl(name);
        assert!(crl.tbs_cert_list.next_update.is_none(), "{name}");
        assert_eq!(
            entries(&crl),
            [(signer.clone(), vec![remove_from_crl(critical)])],
            "{name}"
        );
    }
    let released = run_pe64(&["crl-root-no-next-update-remove-from-crl.crl"]);
    expect_success(&released);
    status_good(&released, "the release");
    assert_eq!(
        decided_without_next_update(&released)[0].1,
        fixture_sha256("crl-root-no-next-update-remove-from-crl.crl")
    );
    // CRL-016: beside another usable CRL no newer than it, a removeFromCRL
    // listing counts and revokes; an older CRL without nextUpdate is now one
    // (CRL-T098), so this pair, which verified before, is revoked.
    expect_failure(
        &run_pe64(&[
            "crl-root-remove-from-crl.crl",
            "crl-root-no-next-update.crl",
        ]),
        1,
        "certificate_revoked",
        "Certificate revoked",
        Some("revocation"),
        None,
    );
    expect_failure(
        &run_pe64(&["crl-root-no-next-update-remove-from-crl-critical.crl"]),
        1,
        "certificate_revoked",
        "Certificate revoked",
        Some("revocation"),
        None,
    );
}

/// LIB-T012: a supplied CRL's issuer attribute that rssig has no short name
/// for is serialized without `name`, never with `name: null`, beside its OID,
/// text and bytes; the unrelated CRL changes no verdict.
#[test]
fn an_issuer_attribute_without_a_short_name_leaves_name_out() {
    let arguments = [
        "verify",
        "--no-system-roots",
        "--roots",
        "fixtures/root.der",
        "--time",
        T,
        "--crl",
        "fixtures/good.crl",
        "--crl",
        "fixtures/crl-unrelated-issuer-serial-number.crl",
    ];
    let output = run_fixture("good-countersignature.exe", &arguments);
    assert_eq!(output.exit_code, 0, "{}", output.json);
    // The issuer of a CRL is the library's object's to give.
    let verification = verify_library_as("good-countersignature.exe", &arguments).unwrap();
    let crls = verification.crls();
    assert_eq!(
        crls[1].sha256(),
        fixture_sha256("crl-unrelated-issuer-serial-number.crl")
    );
    let issuer = &serde_json::to_value(crls[1].issuer()).unwrap();
    assert_eq!(
        issuer["display"].as_str().map(|d| d.contains("unrelated")),
        Some(true),
        "{issuer}"
    );
    let serial = &issuer["rdns"][1][0];
    assert_eq!(serial["oid"], "2.5.4.5", "{serial}");
    assert_eq!(serial["value"], "7", "{serial}");
    assert_eq!(serial["raw_value_hex"], "37", "{serial}");
    assert!(serial.get("name").is_none(), "{serial}");
    assert_eq!(issuer["rdns"][0][0]["name"], "CN", "{issuer}");
}

/// CRL-060: a CRL that repeats an extension, in its own list or in an
/// entry's, is unusable, though webpki reads past a repeated cRLNumber,
/// authorityKeyIdentifier or unknown extension: alone it fails closed as a
/// malformed CRL and a source may replace it (CRL-020); beside a usable CRL it
/// is set aside. The fixture that repeats nothing is accepted alone, so the
/// repeat is all that separates the five.
#[test]
fn crl_060_a_crl_that_repeats_an_extension_is_unusable() {
    let good = run_alone("crl-root-extensions-once.crl");
    assert_eq!(good.exit_code, 0, "{:?}", good.json);
    assert_eq!(good.json["results"][0]["ok"], true);
    for file in [
        "crl-root-repeated-crl-number.crl",
        "crl-root-repeated-aki.crl",
        "crl-root-repeated-extension.crl",
        "crl-root-entry-repeated-extension.crl",
    ] {
        let output = run_alone(file);
        expect_failure(
            &output,
            1,
            "invalid_crl",
            "Invalid CRL",
            Some("revocation"),
            None,
        );
        let error = &output.json["results"][0]["error"];
        let details = &error["details"];
        assert_eq!(details["reason"], "unsupported_or_malformed", "{file}");
        assert_eq!(details["failure"], "repeated_extension", "{file}");
        assert!(details["crl"]["sha256"].is_string(), "{file}");
        assert!(details["crl"].get("der_hex").is_none(), "{file}");
        assert!(
            error["message"]
                .as_str()
                .is_some_and(|message| message.contains("one of its extensions twice")),
            "{file}: {error}"
        );
        assert!(
            details["certificates_with_replaceable_crl"]
                .as_array()
                .is_some_and(|certificates| !certificates.is_empty()),
            "{file}"
        );
        let beside = run_with(file);
        assert_eq!(beside.exit_code, 0, "{file}: {:?}", beside.json);
    }
}

/// CRL-063: a CRL without cRLNumber is usable. The three fixtures are the
/// root's own, current CRL whose one extension is an authorityKeyIdentifier
/// naming the root, so the missing cRLNumber is all that sets them apart from
/// a CRL that is plainly usable: alone, the one that leaves the signer out
/// clears it, and the one that lists it revokes it definitely, so no source
/// is offered to replace it (`certificates_with_replaceable_crl`, CRL-020);
/// the newer one clears the older `revoked.crl`'s listing, which it could not
/// if it were set aside (CRL-016).
#[test]
fn crl_063_a_crl_without_crl_number_is_usable() {
    let aki = x509_cert::der::asn1::ObjectIdentifier::new_unwrap("2.5.29.35");
    for (file, listed) in [
        ("crl-root-no-crl-number.crl", false),
        ("crl-root-no-crl-number-revoked.crl", true),
        ("crl-root-no-crl-number-newer.crl", false),
    ] {
        let tbs = fixture_crl(file).tbs_cert_list;
        let ids: Vec<_> = tbs
            .crl_extensions
            .iter()
            .flatten()
            .map(|extension| (extension.extn_id, extension.critical))
            .collect();
        // The authorityKeyIdentifier alone: no cRLNumber.
        assert_eq!(ids, [(aki, false)], "{file}");
        assert_eq!(tbs.issuer.to_string(), "CN=rssig test root", "{file}");
        let serials: Vec<_> = tbs
            .revoked_certificates
            .iter()
            .flatten()
            .map(|entry| entry.serial_number.as_bytes().to_vec())
            .collect();
        assert_eq!(
            serials,
            if listed { vec![vec![2]] } else { vec![] },
            "{file}"
        );
    }
    let good = run_alone("crl-root-no-crl-number.crl");
    assert_eq!(good.exit_code, 0, "{:?}", good.json);
    assert_eq!(good.json["results"][0]["ok"], true);
    let revoked = run_alone("crl-root-no-crl-number-revoked.crl");
    expect_failure(
        &revoked,
        1,
        "certificate_revoked",
        "Certificate revoked",
        Some("revocation"),
        None,
    );
    let details = &revoked.json["results"][0]["error"]["details"];
    assert!(details.get("certificates_with_replaceable_crl").is_none());
    assert_eq!(
        details["crl"]["sha256"],
        "535394f705eacb5a7cc51d0d31adf0b2d3bdb5bbc82a22e4ab145a9e84eeaf24"
    );
    // The newer CRL is newer than revoked.crl, which lists the signer.
    let older = fixture_crl("revoked.crl").tbs_cert_list;
    let newer = fixture_crl("crl-root-no-crl-number-newer.crl").tbs_cert_list;
    assert!(
        newer.this_update.to_unix_duration() > older.this_update.to_unix_duration(),
        "the newer CRL must be newer than revoked.crl"
    );
    let cleared = run_fixture(
        "good-countersignature.exe",
        &[
            "verify",
            "--no-system-roots",
            "--roots",
            "fixtures/root.der",
            "--crl",
            "fixtures/revoked.crl",
            "--crl",
            "fixtures/crl-root-no-crl-number-newer.crl",
            "--time",
            T,
        ],
    );
    assert_eq!(cleared.exit_code, 0, "{:?}", cleared.json);
    assert_eq!(cleared.json["results"][0]["ok"], true);
}

/// CRL-064 and CRL-016: a CRL that lists one serial more than once is usable,
/// and every entry for the signer's serial is read. The five fixtures are the
/// root's own, current CRL with two entries for one serial and nothing else
/// that sets them apart from a plainly usable CRL: the one listing an
/// unrelated serial (999) twice clears the signer and its TSA; the one listing
/// the signer twice alike revokes it definitely, so no source is offered to
/// replace it (`certificates_with_replaceable_crl`, CRL-020); the one whose
/// two entries are both removeFromCRL releases it (CRL-016); and the two whose
/// entries differ, removeFromCRL and keyCompromise at another date, revoke in
/// either order, since a second entry that revokes counts (CRL-016), where
/// OpenSSL and Bouncy Castle read the first entry alone.
#[test]
fn crl_064_a_crl_that_lists_a_serial_twice_is_usable_and_reads_every_entry() {
    // removeFromCRL (8) and keyCompromise (1), as the entries carry them.
    let reason = |code: u8| vec![("2.5.29.21".to_owned(), false, vec![0x0a, 1, code])];
    let none: Vec<EntryExtension> = Vec::new();
    for (file, serial, reasons, dates_differ, revokes) in [
        (
            "crl-root-other-serial-listed-twice.crl",
            &[0x03, 0xe7][..],
            [none.clone(), none.clone()],
            false,
            false,
        ),
        (
            "crl-root-signer-listed-twice.crl",
            &[2],
            [none.clone(), none.clone()],
            false,
            true,
        ),
        (
            "crl-root-signer-listed-twice-remove-from-crl.crl",
            &[2],
            [reason(8), reason(8)],
            false,
            false,
        ),
        (
            "crl-root-signer-listed-twice-remove-from-crl-first.crl",
            &[2],
            [reason(8), reason(1)],
            true,
            true,
        ),
        (
            "crl-root-signer-listed-twice-remove-from-crl-last.crl",
            &[2],
            [reason(1), reason(8)],
            true,
            true,
        ),
    ] {
        let tbs = fixture_crl(file).tbs_cert_list;
        assert_eq!(tbs.issuer.to_string(), "CN=rssig test root", "{file}");
        let entries: Vec<_> = tbs.revoked_certificates.iter().flatten().collect();
        assert_eq!(entries.len(), 2, "{file}");
        for (entry, extensions) in entries.iter().zip(&reasons) {
            assert_eq!(entry.serial_number.as_bytes(), serial, "{file}");
            let read: Vec<EntryExtension> = entry
                .crl_entry_extensions
                .iter()
                .flatten()
                .map(|e| {
                    (
                        e.extn_id.to_string(),
                        e.critical,
                        e.extn_value.as_bytes().to_vec(),
                    )
                })
                .collect();
            assert_eq!(&read, extensions, "{file}");
        }
        assert_eq!(
            entries[0].revocation_date != entries[1].revocation_date,
            dates_differ,
            "{file}"
        );
        let output = run_alone(file);
        if !revokes {
            assert_eq!(output.exit_code, 0, "{file}: {:?}", output.json);
            assert_eq!(output.json["results"][0]["ok"], true, "{file}");
            continue;
        }
        expect_failure(
            &output,
            1,
            "certificate_revoked",
            "Certificate revoked",
            Some("revocation"),
            None,
        );
        let details = &output.json["results"][0]["error"]["details"];
        assert!(
            details.get("certificates_with_replaceable_crl").is_none(),
            "{file}"
        );
        assert_eq!(details["crl"]["sha256"], partition_sha256(file), "{file}");
    }
}

/// CRL-058 and CRL-059 (CRL-T103): the cases that use the fixtures named below rest on the
/// preferred CRL being the larger encoding, so that a bytes-only order would
/// choose the other, and on the two CRLs being as new as each other, so that
/// the preference is all that tells them apart. A fixture regenerated
/// smaller, or with another thisUpdate, fails here instead of the cases
/// passing for another reason.
#[test]
fn crl_058_and_059_preferred_crls_are_larger_and_tied_on_this_update() {
    let read = |crl: &str| {
        std::fs::read(format!(
            "{}/tests/fixtures/{crl}",
            env!("CARGO_MANIFEST_DIR")
        ))
        .unwrap()
    };
    let this_update = |bytes: &[u8]| {
        <x509_cert::crl::CertificateList as x509_cert::der::Decode>::from_der(bytes)
            .unwrap()
            .tbs_cert_list
            .this_update
            .to_unix_duration()
    };
    // (preferred, the CRL a bytes-only order would choose instead)
    for (preferred, other) in [
        ("path-rollover-padded.crl", "path-rollover-akid.crl"),
        ("crl-root-no-next-update-padded.crl", "good.crl"),
    ] {
        let (preferred_bytes, other_bytes) = (read(preferred), read(other));
        assert!(
            preferred_bytes > other_bytes,
            "{preferred} must sort after {other}"
        );
        assert_eq!(
            this_update(&preferred_bytes),
            this_update(&other_bytes),
            "{preferred} and {other}"
        );
    }
    // The key preference: the padded CRL names no key, the other names one.
    // The nextUpdate preference: the padded CRL has none, the other has one.
    let parse = |crl: &str| {
        <x509_cert::crl::CertificateList as x509_cert::der::Decode>::from_der(&read(crl)).unwrap()
    };
    let aki = "2.5.29.35";
    let has_aki = |crl: &str| {
        parse(crl)
            .tbs_cert_list
            .crl_extensions
            .unwrap_or_default()
            .iter()
            .any(|e| e.extn_id.to_string() == aki)
    };
    assert!(!has_aki("path-rollover-padded.crl") && has_aki("path-rollover-akid.crl"));
    // Each pair agrees on the other tie field, so the one preference under
    // test is all that tells it apart.
    let has_next = |crl: &str| parse(crl).tbs_cert_list.next_update.is_some();
    assert!(has_next("path-rollover-padded.crl") && has_next("path-rollover-akid.crl"));
    assert!(!has_aki("crl-root-no-next-update-padded.crl") && !has_aki("good.crl"));
    assert!(
        parse("crl-root-no-next-update-padded.crl")
            .tbs_cert_list
            .next_update
            .is_none()
    );
    assert!(parse("good.crl").tbs_cert_list.next_update.is_some());
}

/// CRL-059 (CRL-T107): each `crl-059-*-name-the-smallest` case rests on its
/// two tied CRLs being a real tie and on the one it names being the smaller
/// encoding (compared byte by byte, as the verifier does). Each case loads
/// the pair below among its `--crl` arguments (the engine test checks the
/// rest; its other fields are its twin's), the expected `sha256` must be the named file's, the named file
/// must sort first, and each CRL alone must fail with the same code and the
/// same reason (except in the `with-its-reason` pair, where the reasons must
/// differ), so that a fixture regenerated to be set aside, to fail otherwise
/// or to sort the other way fails here instead of the cases passing for
/// another reason.
#[test]
fn crl_059_each_named_crl_of_a_rank_is_the_smaller_of_a_real_tie() {
    use sha2::{Digest, Sha256};
    let root = env!("CARGO_MANIFEST_DIR");
    let read = |file: &str| std::fs::read(format!("{root}/tests/fixtures/{file}")).unwrap();
    let cases: serde_json::Value =
        serde_json::from_slice(&std::fs::read(format!("{root}/tests/cases.json")).unwrap())
            .unwrap();
    let find = |id: &str| {
        cases["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|case| case["id"] == id)
            .unwrap_or_else(|| panic!("no case {id}"))
            .clone()
    };
    let failure = |output: &Output| {
        let error = &output.json["results"][0]["error"];
        (error["code"].clone(), error["details"]["reason"].clone())
    };
    // (case, the CRL it names, the larger CRL tied with it)
    for (id, named, other) in [
        (
            "crl-059-expired-crls-name-the-smallest",
            "expired.crl",
            "crl-root-expired-revoked.crl",
        ),
        (
            "crl-059-not-yet-valid-crls-name-the-smallest",
            "bad-crl-not-yet-valid.crl",
            "crl-root-not-yet-valid-revoked.crl",
        ),
        (
            "crl-059-unusable-crls-of-one-rank-name-the-smallest-with-its-reason",
            "crl-root-malformed-aki.crl",
            "crl-root-repeated-extension.crl",
        ),
        (
            "crl-059-unsupported-signature-crls-name-the-smallest",
            "crl-root-unsupported-signature-algorithm.crl",
            "crl-root-unsupported-signature-algorithm-revoked.crl",
        ),
        (
            "crl-059-crls-of-an-issuer-without-crl-sign-name-the-smallest",
            "path-root.crl",
            "path-root-akid.crl",
        ),
        (
            "crl-059-forged-crls-name-the-smallest",
            "forged.crl",
            "crl-root-forged-revoked.crl",
        ),
    ] {
        assert!(
            read(named) < read(other),
            "{named} must sort before {other}"
        );
        let named_sha = format!("{:x}", Sha256::digest(read(named)));
        // Whether the named CRL is loaded before its partner, in the case
        // and in its twin: the two orders must differ.
        let mut named_first = Vec::new();
        // Everything but the id and the `--crl` arguments, which the twin must
        // share: it is the same case with the order reversed.
        let mut shared = Vec::new();
        for case_id in [id.to_string(), format!("{id}-reversed")] {
            let case = find(&case_id);
            assert_eq!(
                case["expect"]["json"]["results"][0]["error"]["details"]["crl"]["sha256"],
                named_sha.as_str(),
                "{case_id} names {named}"
            );
            let command: Vec<&str> = case["command"]
                .as_array()
                .unwrap()
                .iter()
                .map(|a| a.as_str().unwrap())
                .collect();
            let tied = [named, other].map(|f| format!("fixtures/{f}"));
            let crls: Vec<&str> = command
                .windows(2)
                .filter(|pair| pair[0] == "--crl" && tied.iter().any(|t| t == pair[1]))
                .map(|pair| pair[1])
                .collect();
            let others: Vec<String> = command
                .iter()
                .enumerate()
                .filter(|&(i, a)| *a != "--crl" && !(i > 0 && command[i - 1] == "--crl"))
                .map(|(_, a)| a.to_string())
                .collect();
            // The whole case but its id and the `--crl` arguments: the
            // input, the scripted answers and the expectation too.
            let mut rest = case.clone();
            rest.as_object_mut().unwrap().remove("id");
            rest["command"] = serde_json::json!(others);
            shared.push(rest);
            assert_eq!(crls.len(), 2, "{case_id} loads the pair");
            named_first.push(crls[0] == format!("fixtures/{named}"));
            assert!(
                tied.iter().all(|t| crls.contains(&t.as_str())),
                "{case_id} loads {named} and {other}"
            );
            // The same arguments with one of the pair left out: each one
            // alone fails as the named one does.
            let alone = |keep: &str| {
                let mut args: Vec<&str> = Vec::new();
                let mut i = 0;
                while i < command.len() {
                    if command[i] == "--crl"
                        && tied.iter().any(|t| t == command[i + 1])
                        && command[i + 1] != keep
                    {
                        i += 2;
                        continue;
                    }
                    args.push(command[i]);
                    i += 1;
                }
                run_fixture(case["input"].as_str().unwrap(), &args)
            };
            let [named_alone, other_alone] = tied.clone().map(|keep| alone(&keep));
            // The code always; the reason too, except in the one pair that
            // pins that the named CRL's reason is the one reported.
            let ((code, reason), (other_code, other_reason)) =
                (failure(&named_alone), failure(&other_alone));
            assert_eq!(
                code, other_code,
                "{case_id}: {named} and {other} fail alike"
            );
            if id.contains("with-its-reason") {
                assert_ne!(reason, other_reason, "{case_id}: the reasons differ");
            } else {
                assert_eq!(reason, other_reason, "{case_id}");
            }
            assert_eq!(
                failure(&named_alone).0,
                case["expect"]["json"]["results"][0]["error"]["code"],
                "{case_id}"
            );
        }
        assert_eq!(shared.len(), 2, "{id} and its twin");
        assert_eq!(
            shared[0], shared[1],
            "{id}: the twin differs in more than order"
        );
        assert_eq!(named_first.len(), 2, "{id} and its twin");
        assert_ne!(
            named_first[0], named_first[1],
            "{id}: the twin loads the named CRL on the other side of its partner"
        );
    }
}

/// How many members named `crls` `value` holds, at any depth.
fn crl_lists(value: &Value) -> usize {
    match value {
        Value::Object(members) => members
            .iter()
            .map(|(name, member)| usize::from(name == "crls") + crl_lists(member))
            .sum(),
        Value::Array(elements) => elements.iter().map(crl_lists).sum(),
        _ => 0,
    }
}

/// CRL-065: with `--include crls` a result of any format lists the CRLs its
/// trust store held once, in the store's order, each by its SHA-256 and as
/// `pem`, and no signature's or timestamp's entry holds a list of its own; a
/// bundle's members add none. Without the option no CRL is listed, and the
/// library's result holds each as an object that gives its header and never
/// lists its entries. Without revocation there is no list.
#[test]
fn crl_065_every_format_lists_the_crls_once_by_digest_and_header() {
    // Supplied in the order that is not the order of their digests, so a
    // list sorted by digest would not pass for the store's order.
    let supplied = ["crl-unrelated-1500-entries.crl", "good.crl"];
    assert!(fixture_sha256(supplied[0]) > fixture_sha256(supplied[1]));
    let arguments = |extra: &[&'static str]| {
        let mut arguments = vec![
            "verify",
            "--no-system-roots",
            "--roots",
            "fixtures/root.der",
            "--crl",
            "fixtures/crl-unrelated-1500-entries.crl",
            "--crl",
            "fixtures/good.crl",
            "--time",
            T,
        ];
        arguments.extend(extra);
        arguments
    };
    let run = |input: &str, extra: &[&'static str]| {
        let output = run_fixture(input, &arguments(extra));
        expect_success(&output);
        output
    };
    for input in [
        "good-nested.exe",
        "good-countersignature.exe",
        "msi-good-pe64.msi",
        "good.cab",
        "good.navx",
        "good-powershell.ps1",
        "good-psxml.ps1xml",
        "good-wsh-countersignature.js",
        "good-rdp-signing-usage.rdp",
        "good.appx",
        "good.appxbundle",
    ] {
        let output = run(input, &["--include", "crls"]);
        let result = &output.json["results"][0];
        assert_eq!(crl_lists(result), 1, "{input}");
        let listed = result["crls"].as_array().unwrap();
        assert_eq!(
            listed.iter().map(|crl| &crl["sha256"]).collect::<Vec<_>>(),
            supplied.map(fixture_sha256).iter().collect::<Vec<_>>(),
            "{input}"
        );
        for crl in listed {
            assert_eq!(
                crl.as_object().unwrap().keys().collect::<Vec<_>>(),
                ["pem", "sha256"],
                "{input}"
            );
        }
        // Typed, in the answer read back too.
        assert_eq!(output.success().crls.len(), 2, "{input}");
        // Not asked for, no CRL is listed, and the 1,500 entries are not in
        // the result.
        let plain = run(input, &[]);
        assert_eq!(crl_lists(&plain.json), 0, "{input}");
        assert!(plain.success().crls.is_empty(), "{input}");
        assert!(
            plain.json.to_string().len() < fixture_sha256(supplied[0]).len() * 1500,
            "{input}"
        );
        // The library's result holds the same CRLs, in the store's order,
        // each with its header.
        let verification = verify_library_as(input, &arguments(&[])).unwrap();
        let held = verification.crls();
        assert_eq!(
            held.iter().map(|crl| crl.sha256()).collect::<Vec<_>>(),
            supplied.map(fixture_sha256),
            "{input}"
        );
        for (crl, name) in held.iter().zip(supplied) {
            let fixture = fixture_crl(name).tbs_cert_list;
            assert_eq!(
                crl.this_update(),
                fixture.this_update.to_unix_duration().as_secs() as i64,
                "{input}"
            );
            assert_eq!(
                crl.next_update(),
                fixture
                    .next_update
                    .map(|time| time.to_unix_duration().as_secs() as i64),
                "{input}"
            );
            assert!(!crl.issuer().display.is_empty(), "{input}");
            assert!(crl.signature_algorithm().oid.starts_with("1.2."), "{input}");
            let extensions = fixture.crl_extensions.map_or(0, |list| list.len());
            assert_eq!(crl.extensions().len(), extensions, "{input}");
        }
        for member in verification.bundle_members() {
            assert!(member.crls().is_empty(), "{input}");
        }
        // Revocation not checked: the store's CRLs were not read, and none
        // is listed, asked for or not.
        let unchecked = run(input, &["--no-revocation", "--include", "crls"]);
        assert_eq!(crl_lists(&unchecked.json), 0, "{input}");
        assert!(unchecked.success().crls.is_empty(), "{input}");
        let unchecked = verify_library_as(input, &arguments(&["--no-revocation"])).unwrap();
        assert!(unchecked.crls().is_empty(), "{input}");
    }
}

/// CRL-067: a partition whose issuingDistributionPoint has a field out of DER
/// order or repeated is unusable, as OpenSSL and Bouncy Castle refuse it. In
/// DER order, the point before the role, it is read: for a signer that lists
/// no points it names another point, and is out of scope (CRL-009).
#[test]
fn crl_067_a_partition_whose_fields_are_out_of_order_or_repeated_is_unusable() {
    for (input, crl) in [
        ("good-path-basic.exe", "crl-issuer-idp-point-after-role.crl"),
        ("crl-leaf-crl-dp.exe", "crl-issuer-idp-role-repeated.crl"),
    ] {
        let output = run_path_crls(input, &[crl]);
        expect_failure(
            &output,
            1,
            "invalid_crl",
            "Invalid CRL",
            Some("revocation"),
            None,
        );
        let details = &output.json["results"][0]["error"]["details"];
        assert_eq!(details["reason"], "malformed_extensions", "{crl}");
        assert!(details["crl"]["sha256"].is_string(), "{crl}");
    }
    let ordered = run_path_crls("good-path-basic.exe", &["crl-issuer-idp-match-user.crl"]);
    assert_eq!(
        ordered.json["results"][0]["error"]["details"]["reason"], "distribution_point_scope",
        "{:?}",
        ordered.json
    );
}

/// A signer whose issuer has several other certificates of its name in the
/// file, each of another key (CRL-T092), with the root's CRL and `crls`, in
/// that order and the reverse: both must give the same result.
fn run_signers(input: &str, crls: &[&str]) -> Output {
    // What a result says apart from its list of the CRLs supplied.
    let said = |output: &Output| {
        let result = &output.json["results"][0];
        (result["signatures"].clone(), result["error"].clone())
    };
    let run = |crls: &[&str]| run_path_exact("crl-signer-root.der", input, crls);
    let mut crls = [&["crl-signer-root.crl"], crls].concat();
    let output = run(&crls);
    crls.reverse();
    let reversed = run(&crls);
    assert_eq!(said(&output), said(&reversed), "{crls:?}");
    assert_eq!(output.exit_code, reversed.exit_code);
    output
}

#[test]
fn crl_007_a_crl_of_another_certified_key_of_the_issuer_decides() {
    for crl in [
        "crl-signer-separate.crl",
        "crl-signer-separate-by-serial.crl",
    ] {
        let output = run_signers("good-crl-signers.exe", &[crl]);
        expect_success(&output);
        let result = &output.json["results"][0];
        assert_eq!(result["policy"]["revocation"], "crl", "{crl}");
        // The signer, its issuer and the root: the CRL's signer is on no path
        // the result names.
        let path = &result["signatures"][0]["path"];
        assert_eq!(path.as_array().unwrap().len(), 3, "{crl}");
        // The library's path says how its revocation was decided.
        let time: u64 = T.parse().unwrap();
        let crls = [
            "fixtures/crl-signer-root.crl".to_string(),
            format!("fixtures/{crl}"),
        ];
        let crls: Vec<&str> = crls.iter().map(String::as_str).collect();
        let verification = verify_library(
            "good-crl-signers.exe",
            &["fixtures/crl-signer-root.der"],
            &crls,
            time,
        )
        .unwrap();
        let path = first_verified(&verification).path().unwrap();
        let status = path.revocation().status;
        assert_eq!(
            status,
            rssig_engine::domain::RevocationStatus::Good,
            "{crl}"
        );
        assert_eq!(path.certificates().len(), 3, "{crl}");
    }
}

/// CRL-069: the root's CRL without nextUpdate decides for the signer's issuer
/// and for the CRL signer, which is on no path the result names: its warning
/// names the signer too, and the other does not.
#[test]
fn crl_069_a_crl_that_decides_for_a_crl_signer_is_named_with_the_signer() {
    let crls = [
        "crl-signer-root-no-next-update.crl",
        "crl-signer-separate.crl",
    ];
    let output = run_path_exact("crl-signer-root.der", "good-crl-signers.exe", &crls);
    expect_success(&output);
    let signature = &output.json["results"][0]["signatures"][0];
    let path = signature["path"].as_array().unwrap();
    let warnings = signature["warnings"].as_array().unwrap();
    assert_eq!(warnings.len(), 2);
    for warning in warnings {
        assert_eq!(warning["code"], "decided_without_next_update");
        assert_eq!(warning["path"], "signer");
        assert_eq!(warning["crl_sha256"], fixture_sha256(crls[0]));
    }
    assert_eq!(warnings[0]["certificate_sha256"], path[1]["sha256"]);
    assert!(warnings[0].get("crl_signer_sha256").is_none());
    let signer = &warnings[1]["crl_signer_sha256"];
    assert_eq!(&warnings[1]["certificate_sha256"], signer);
    assert!(path.iter().all(|on| &on["sha256"] != signer));
}

#[test]
fn crl_007_a_listing_revokes_whichever_certified_key_signed_it() {
    for (crls, listing) in [
        (
            &["crl-signer-separate-lists-signer.crl"][..],
            "crl-signer-separate-lists-signer.crl",
        ),
        (
            &[
                "crl-signer-issuer-older.crl",
                "crl-signer-separate-lists-signer.crl",
            ],
            "crl-signer-separate-lists-signer.crl",
        ),
        (
            &[
                "crl-signer-issuer-older-lists-signer.crl",
                "crl-signer-separate.crl",
            ],
            "crl-signer-issuer-older-lists-signer.crl",
        ),
        (
            &[
                "crl-signer-issuer-older-unusable-lists-signer.crl",
                "crl-signer-separate.crl",
            ],
            "crl-signer-issuer-older-unusable-lists-signer.crl",
        ),
    ] {
        let output = run_signers("good-crl-signers.exe", crls);
        assert_eq!(output.exit_code, 1);
        let error = &output.json["results"][0]["error"];
        assert_eq!(error["code"], "certificate_revoked", "{crls:?}");
        // The error names the CRL that lists the certificate.
        let named = &error["details"]["crl"]["sha256"];
        assert_eq!(named, &fixture_sha256(listing), "{crls:?}");
    }
}

#[test]
fn crl_016_a_crl_of_another_key_keeps_the_issuers_own_from_releasing() {
    let releases = "crl-signer-issuer-older-releases-signer.crl";
    expect_success(&run_signers("good-crl-signers.exe", &[releases]));
    let crls = [releases, "crl-signer-separate.crl"];
    let output = run_signers("good-crl-signers.exe", &crls);
    assert_eq!(output.exit_code, 1);
    let error = &output.json["results"][0]["error"];
    assert_eq!(error["code"], "certificate_revoked");
    let named = &error["details"]["crl"]["sha256"];
    assert_eq!(named, &fixture_sha256(releases));
}

#[test]
fn crl_068_a_crl_whose_signer_is_revoked_is_reported_as_such() {
    let output = run_signers("good-crl-signers.exe", &["crl-signer-revoked.crl"]);
    assert_eq!(output.exit_code, 1);
    let error = &output.json["results"][0]["error"];
    assert_eq!(error["code"], "invalid_crl");
    assert_eq!(error["stage"], "revocation");
    assert_eq!(error["details"]["reason"], "crl_signer_revoked");
    // Beside a CRL that a certified key signed, it changes nothing.
    let crls = ["crl-signer-revoked.crl", "crl-signer-separate.crl"];
    expect_success(&run_signers("good-crl-signers.exe", &crls));
}

#[test]
fn limit_011_the_ninth_crl_signer_is_refused() {
    let crls = ["crl-signer-ninth.crl"];
    expect_success(&run_signers("limit-crl-signers-8.exe", &crls));
    let output = run_signers("limit-crl-signers-9.exe", &crls);
    assert_eq!(output.exit_code, 1);
    let error = &output.json["results"][0]["error"];
    assert_eq!(error["code"], "resource_limit_exceeded");
    assert_eq!(error["stage"], "cms");
    let details = &error["details"];
    assert_eq!(details["resource"], "crl_signers");
    assert_eq!(details["limit"], 8);
    assert_eq!(details["used"], 8);
    assert_eq!(details["requested"], 1);
}
