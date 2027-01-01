//! PATH-T001: exact selected chains and typed path-check failures, with offline CRLs.
use super::support::*;
use rssig_engine::domain::{ErrorCode, KeyUsageName, Stage};
use serde_json::Value;
use sha2::{Digest, Sha256};

/// The command line of [`run`]: `roots` and the four path CRLs.
fn path_arguments(roots: &str) -> [&str; 14] {
    [
        "verify",
        "--no-system-roots",
        "--roots",
        roots,
        "--time",
        "1800000000",
        "--crl",
        "fixtures/path-root.crl",
        "--crl",
        "fixtures/path-issuer.crl",
        "--crl",
        "fixtures/path-upper.crl",
        "--crl",
        "fixtures/path-other-root.crl",
    ]
}
fn run(input: &str, roots: &str) -> Output {
    run_fixture(input, &path_arguments(roots))
}
fn selected(input: &str, roots: &str, certificates: &[&str]) {
    use rssig_engine::domain::{RevocationMethod, RevocationStatus};
    let output = run(input, roots);
    assert_eq!(output.exit_code, 0, "{}", output.json);
    expect_success(&output);
    let result = &output.json["results"][0];
    assert_eq!(result["policy"]["trust"], "roots");
    assert_eq!(result["policy"]["revocation"], "crl");
    let sig = &result["signatures"][0];
    assert_eq!(sig["time"]["at"], 1_800_000_000u64);
    let chain = sig["path"].as_array().unwrap();
    assert_eq!(chain.len(), certificates.len());
    assert_eq!(sig["signer"], chain[0]);
    // The library's result holds the path's certificates and how their
    // revocation was decided.
    let verification = verify_library_as(input, &path_arguments(roots)).unwrap();
    let verified = first_verified(&verification);
    let path = verified.path().unwrap();
    assert_eq!(path.revocation().status, RevocationStatus::Good);
    assert_eq!(path.revocation().method, Some(RevocationMethod::Crl));
    assert_eq!(path.validation_time(), 1_800_000_000u64);
    assert_eq!(path.certificates().len(), certificates.len());
    assert_eq!(verified.signer().der(), path.certificates()[0].der());
    for ((named, held), name) in chain.iter().zip(path.certificates()).zip(certificates) {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures")
            .join(format!("path-{name}.der"));
        let bytes = std::fs::read(path).unwrap();
        let digest = format!("{:x}", Sha256::digest(&bytes));
        assert_eq!(named["sha256"], digest, "selected certificate {name}");
        assert_eq!(held.sha256(), digest, "selected certificate {name}");
        assert_eq!(held.der(), bytes, "selected certificate {name}");
    }
    // The typed domain result must carry the same complete chain.
    assert_eq!(
        output.success().signatures[0].path.len(),
        certificates.len()
    );
}
/// A rejected file's result reports no signature as verified and names no
/// signer.
fn no_verified_signature(result: &Value) {
    let signatures = result.get("signatures").and_then(Value::as_array);
    for signature in signatures.into_iter().flatten() {
        assert_eq!(signature["verified"], false, "{result}");
        assert!(signature.get("signer").is_none(), "{result}");
    }
}
/// The command accepts `input` when no path is required, and the library's
/// result holds these certificates ([`certificate_reports`]).
fn integrity_only_reports(input: &str) -> Value {
    let output = integrity_only(input);
    assert_eq!(output.json["results"][0]["policy"]["trust"], "none");
    let verification = verify_library_integrity(input, 1_800_000_000).unwrap();
    certificate_reports(&verification)
}
/// The command accepts `input` under `roots` and the path CRLs ([`run`]),
/// and the library's result holds these certificates
/// ([`certificate_reports`]).
fn path_reports(input: &str, roots: &str) -> Value {
    let output = run(input, roots);
    assert_eq!(output.exit_code, 0, "{}", output.json);
    let verification = verify_library_as(input, &path_arguments(roots)).unwrap();
    let held = certificate_reports(&verification);
    let answered = &output.json["results"][0]["signatures"][0];
    assert_eq!(answered["signer"]["sha256"], held["certificate"]["sha256"]);
    held
}
fn rejected(input: &str, roots: &str, code: ErrorCode, stage: Stage, diagnostic: &str) {
    let output = run(input, roots);
    assert_eq!(output.exit_code, 1, "{}", output.json);
    let error = &output.json["results"][0]["error"];
    assert_eq!(
        error["code"],
        serde_json::to_value(code).unwrap(),
        "{error}"
    );
    assert_eq!(
        error["stage"],
        serde_json::to_value(stage).unwrap(),
        "{error}"
    );
    assert!(
        error["message"].as_str().unwrap().contains(diagnostic),
        "{error}"
    );
    no_verified_signature(&output.json["results"][0]);
}

/// `input` verifies under `roots` with the CRLs of its chain.
fn accepted(input: &str, roots: &str) {
    let output = run(input, roots);
    assert_eq!(output.exit_code, 0, "{input}: {}", output.json);
    expect_success(&output);
}

#[test]
fn good_path_basic() {
    selected(
        "good-path-basic.exe",
        "fixtures/path-root.der",
        &["leaf", "issuer", "root"],
    );
}

#[test]
fn bad_path_ca_false() {
    rejected(
        "bad-path-ca-false.exe",
        "fixtures/path-root.der",
        ErrorCode::CertificateChainInvalid,
        Stage::CertificateChain,
        "an issuing certificate is not a CA certificate",
    );
}

#[test]
fn bad_path_ca_missing_bc() {
    rejected(
        "bad-path-ca-missing-bc.exe",
        "fixtures/path-root.der",
        ErrorCode::CertificateChainInvalid,
        Stage::CertificateChain,
        "an issuing certificate is not a CA certificate",
    );
}

/// PATH-003: a signer may be a CA.
#[test]
fn good_path_leaf_ca() {
    accepted("good-path-leaf-ca.exe", "fixtures/path-root.der");
}

#[test]
fn bad_path_ca_critical() {
    rejected(
        "bad-path-ca-critical.exe",
        "fixtures/path-root.der",
        ErrorCode::CertificateChainInvalid,
        Stage::CertificateChain,
        "a certificate has a critical extension that is not processed",
    );
}

/// PATH-006: the signedCertificateTimestampList extension, which rssig does
/// not process.
const SCT_LIST: &str = "1.3.6.1.4.1.11129.2.4.2";

/// PATH-006: rssig itself rejects a signer with a critical extension it does
/// not process, before any path is built, and names the extension and the
/// signer, whatever webpki keeps.
fn unknown_critical_extension_in_the_signer(input: &str, oid: &str) {
    let output = run(input, "fixtures/path-root.der");
    assert_eq!(output.exit_code, 1, "{}", output.json);
    no_verified_signature(&output.json["results"][0]);
    let error = &output.json["results"][0]["error"];
    assert_eq!(error["code"], "certificate_chain_invalid", "{error}");
    assert_eq!(error["stage"], "certificate_chain", "{error}");
    let details = &error["details"];
    assert_eq!(details["reason"], "unknown_critical_extension", "{error}");
    assert_eq!(details["extension"], oid, "{error}");
    let sha256 = details["certificate_sha256"].as_str().unwrap();
    assert_eq!(details["certificate"]["sha256"], sha256, "{error}");
    // The signer is judged before any usage.
    for usage in ["required_eku", "lifetime_signing", "signing_time"] {
        assert!(details.get(usage).is_none(), "{error}");
    }
}

#[test]
fn bad_path_leaf_critical() {
    unknown_critical_extension_in_the_signer("bad-path-leaf-critical.exe", "1.2.3.4.5");
}

#[test]
fn bad_path_leaf_critical_sct() {
    unknown_critical_extension_in_the_signer("bad-path-leaf-critical-sct.exe", SCT_LIST);
}

/// PATH-006 before PATH-007 and PATH-008: a signer with a critical
/// unfamiliar extension and no extKeyUsage, or a keyUsage without
/// digitalSignature, is reported for the extension, not `invalid_eku` or
/// `invalid_key_usage`.
#[test]
fn unknown_critical_extension_is_reported_before_the_signers_usage() {
    for input in [
        "bad-path-leaf-critical-no-eku.exe",
        "bad-path-leaf-critical-no-ds.exe",
    ] {
        unknown_critical_extension_in_the_signer(input, "1.2.3.4.5");
        // The usage defect is really there, so the order is what is pinned.
        let signer = named_by_the_error(input, "path-root.der", &[]);
        if input.contains("no-eku") {
            assert!(signer.extended_key_usage().unwrap().is_none());
            let extensions = signer.extensions();
            assert!(!extensions.iter().any(|e| e.oid == "2.5.29.37"));
        } else {
            let usages = signer.key_usage().unwrap().unwrap().usages;
            assert_eq!(usages, [KeyUsageName::KeyEncipherment]);
        }
    }
}

/// PATH-006: an intermediate with a critical SCT list fails the path. webpki
/// 0.103.16 keeps no SCT list and rejects it while it builds the path, before
/// rssig's path callback (`UnsupportedCriticalExtension`, no reason); a
/// webpki that keeps it (0.103.17) leaves it to the callback, which names it.
/// Either way it fails, so the case pins only the code and stage.
#[test]
fn bad_path_ca_critical_sct() {
    let output = run("bad-path-ca-critical-sct.exe", "fixtures/path-root.der");
    assert_eq!(output.exit_code, 1, "{}", output.json);
    no_verified_signature(&output.json["results"][0]);
    let error = &output.json["results"][0]["error"];
    assert_eq!(error["code"], "certificate_chain_invalid", "{error}");
    assert_eq!(error["stage"], "certificate_chain", "{error}");
    let details = &error["details"];
    match details.get("reason") {
        None => assert!(
            error["message"]
                .as_str()
                .unwrap()
                .contains("a certificate has a critical extension that is not processed"),
            "{error}"
        ),
        Some(reason) => {
            assert_eq!(reason, "unknown_critical_extension", "{error}");
            assert_eq!(details["extension"], SCT_LIST, "{error}");
            // The intermediate is blamed: the embedded certificate other
            // than the signer, as an integrity-only run reports it.
            let integrity =
                verify_library_integrity("bad-path-ca-critical-sct.exe", 1_800_000_000).unwrap();
            let signature = first_verified(&integrity);
            let signer = signature.signer().sha256();
            let embedded = signature.certificates().iter();
            let embedded: Vec<_> = embedded.filter(|c| c.sha256() != signer).collect();
            assert_eq!(embedded.len(), 1, "{error}");
            assert_eq!(
                details["certificate_sha256"],
                embedded[0].sha256(),
                "{error}"
            );
            assert_eq!(details["certificate"]["sha256"], signer, "{error}");
            assert_eq!(details["required_eku"], "1.3.6.1.5.5.7.3.3", "{error}");
        }
    }
}

/// PATH-013: each extension rssig or webpki decodes, given a value that does
/// not decode as it, on the signing leaf (`leaf`) or the intermediate (`ca`).
const MALFORMED_EXTENSIONS: [(&str, &str); 8] = [
    ("bc", "2.5.29.19"),
    ("ku", "2.5.29.15"),
    ("eku", "2.5.29.37"),
    ("san", "2.5.29.17"),
    ("nc", "2.5.29.30"),
    ("crldp", "2.5.29.31"),
    ("ski", "2.5.29.14"),
    ("aki", "2.5.29.35"),
];

fn malformed_extension_fails_the_path(certificate: &str) {
    let mut certificates = Vec::new();
    for (label, oid) in MALFORMED_EXTENSIONS {
        let output = run(
            &format!("bad-path-{certificate}-malformed-{label}.exe"),
            "fixtures/path-root.der",
        );
        assert_eq!(output.exit_code, 1, "{label}: {}", output.json);
        no_verified_signature(&output.json["results"][0]);
        let error = &output.json["results"][0]["error"];
        assert_eq!(
            error["code"], "certificate_chain_invalid",
            "{label}: {error}"
        );
        assert_eq!(error["stage"], "certificate_chain", "{label}: {error}");
        let details = &error["details"];
        // webpki itself rejects an intermediate whose basicConstraints,
        // extKeyUsage or nameConstraints does not decode while it builds the
        // path, before rssig's path callback can name the extension.
        if certificate == "ca" && ["bc", "eku", "nc"].contains(&label) {
            assert!(details.get("reason").is_none(), "{label}: {error}");
            assert!(
                error["message"]
                    .as_str()
                    .unwrap()
                    .contains("a certificate is not valid DER"),
                "{label}: {error}"
            );
            continue;
        }
        assert_eq!(details["reason"], "malformed_extension", "{label}: {error}");
        assert_eq!(details["extension"], oid, "{label}: {error}");
        let sha256 = details["certificate_sha256"].as_str().unwrap();
        assert_eq!(sha256.len(), 64, "{label}: {error}");
        // details.certificate is the signer, as for every certificate this
        // test changes (PATH-013).
        let signer = &details["certificate"];
        assert!(signer.is_object(), "{error}");
        assert_eq!(signer["sha256"] == sha256, certificate == "leaf", "{label}");
        certificates.push(sha256.to_owned());
    }
    // Each fixture changes one certificate, so each names its own.
    let named = certificates.len();
    certificates.sort();
    certificates.dedup();
    assert_eq!(certificates.len(), named);
    assert_eq!(
        named,
        MALFORMED_EXTENSIONS.len() - if certificate == "ca" { 3 } else { 0 }
    );
}

#[test]
fn intermediate_san_that_is_no_sequence_fails_in_webpki() {
    rejected(
        "bad-path-ca-san-not-a-sequence.exe",
        "fixtures/path-root.der",
        ErrorCode::CertificateChainInvalid,
        Stage::CertificateChain,
        "a certificate is not valid DER",
    );
}

#[test]
fn malformed_extension_in_the_leaf_fails_the_path() {
    malformed_extension_fails_the_path("leaf");
}

#[test]
fn malformed_extension_in_an_intermediate_fails_the_path() {
    malformed_extension_fails_the_path("ca");
}

#[test]
fn malformed_intermediate_is_passed_over_for_a_valid_issuer() {
    selected(
        "good-path-ca-malformed-first.exe",
        "fixtures/path-root.der",
        &["leaf", "issuer", "root"],
    );
}

#[test]
fn repeated_extension_fails_the_path() {
    // PATH-014: any extension, in the leaf or an intermediate.
    let mut certificates = Vec::new();
    for (who, label, oid) in [
        ("leaf", "ski", "2.5.29.14"),
        ("leaf", "eku", "2.5.29.37"),
        ("leaf", "unfamiliar", "1.2.3.4.5"),
        ("ca", "ski", "2.5.29.14"),
    ] {
        let output = run(
            &format!("bad-path-{who}-repeated-{label}.exe"),
            "fixtures/path-root.der",
        );
        assert_eq!(output.exit_code, 1, "{who} {label}: {}", output.json);
        no_verified_signature(&output.json["results"][0]);
        let error = &output.json["results"][0]["error"];
        assert_eq!(error["code"], "certificate_chain_invalid", "{error}");
        assert_eq!(error["stage"], "certificate_chain", "{error}");
        let details = &error["details"];
        assert_eq!(details["reason"], "repeated_extension", "{error}");
        assert_eq!(details["extension"], oid, "{error}");
        let sha256 = details["certificate_sha256"].as_str().unwrap();
        // details.certificate is the signer, as for every certificate this
        // test changes (PATH-014). Its report marks a repeat of an extension
        // the report decodes.
        let signer = &details["certificate"];
        assert!(signer.is_object(), "{error}");
        assert_eq!(
            signer["sha256"] == sha256,
            who == "leaf",
            "{who} {label}: {error}"
        );
        // The signer is judged before any usage; an intermediate with it.
        assert_eq!(
            details.get("required_eku").is_some(),
            who == "ca",
            "{error}"
        );
        certificates.push(sha256.to_owned());
    }
    certificates.sort();
    certificates.dedup();
    assert_eq!(certificates.len(), 4);
}

#[test]
fn intermediate_repeating_an_extension_webpki_keeps_fails_in_webpki() {
    rejected(
        "bad-path-ca-repeated-bc.exe",
        "fixtures/path-root.der",
        ErrorCode::CertificateChainInvalid,
        Stage::CertificateChain,
        "a certificate carries one of its extensions twice",
    );
}

#[test]
fn repeating_intermediate_is_passed_over_for_a_valid_issuer() {
    selected(
        "good-path-ca-repeated-first.exe",
        "fixtures/path-root.der",
        &["leaf", "issuer", "root"],
    );
}

#[test]
fn repeat_is_reported_before_an_earlier_malformed_value() {
    // PATH-014 with PATH-013: the subjectKeyIdentifier that does not decode
    // comes first, the repeated authorityKeyIdentifier is reported.
    for who in ["leaf", "ca"] {
        let output = run(
            &format!("bad-path-{who}-repeated-and-malformed.exe"),
            "fixtures/path-root.der",
        );
        assert_eq!(output.exit_code, 1, "{who}: {}", output.json);
        let error = &output.json["results"][0]["error"];
        assert_eq!(error["code"], "certificate_chain_invalid", "{error}");
        assert_eq!(error["stage"], "certificate_chain", "{error}");
        assert_eq!(error["details"]["reason"], "repeated_extension", "{error}");
        assert_eq!(error["details"]["extension"], "2.5.29.35", "{error}");
    }
}

/// PATH-014: a candidate that repeats an extension webpki keeps fails in
/// webpki, with its message and no `details.reason`.
fn fails_in_webpki(input: &str, roots: &str) {
    let output = run(input, roots);
    assert_eq!(output.exit_code, 1, "{}", output.json);
    no_verified_signature(&output.json["results"][0]);
    let error = &output.json["results"][0]["error"];
    assert_eq!(error["code"], "certificate_chain_invalid", "{error}");
    assert_eq!(error["stage"], "certificate_chain", "{error}");
    let message = error["message"].as_str().unwrap();
    assert!(
        message.contains("a certificate carries one of its extensions twice"),
        "{error}"
    );
    assert!(error["details"].get("reason").is_none(), "{error}");
}

#[test]
fn intermediate_repeating_its_san_fails_in_webpki() {
    fails_in_webpki("bad-path-ca-repeated-san.exe", "fixtures/path-root.der");
}

#[test]
fn intermediate_webpki_rejects_is_passed_over_for_a_valid_issuer() {
    selected(
        "good-path-ca-repeated-san-first.exe",
        "fixtures/path-root.der",
        &["leaf", "issuer", "root"],
    );
}

#[test]
fn a_candidate_that_does_not_read_is_blamed_only_for_the_name_sought() {
    // PATH-044: the signer names it as its issuer, though no path through it
    // or its valid copy reaches the root.
    fails_in_webpki(
        "good-path-ca-repeated-san-first.exe",
        "fixtures/path-other-root.der",
    );
    // On no path, it changes nothing: the result is the one of the same file
    // with a CA that reads, and it hides no missing keyCertSign (PATH-035).
    for input in [
        "bad-path-unrelated-repeated-issuer.exe",
        "bad-path-unrelated-issuer.exe",
    ] {
        rejected(
            input,
            "fixtures/path-root.der",
            ErrorCode::UntrustedRoot,
            Stage::CertificateChain,
            "no issuer chains the signer certificate to a configured trust anchor",
        );
    }
    rejected(
        "bad-path-ca-ku-beside-unrelated-repeated-issuer.exe",
        "fixtures/path-root.der",
        ErrorCode::InvalidKeyUsage,
        Stage::CertificateChain,
        "intermediate certificate KeyUsage lacks keyCertSign",
    );
}

#[test]
fn non_ascii_ia5_string_in_the_leaf_san_fails_the_path() {
    let output = run("bad-path-leaf-san-non-ascii.exe", "fixtures/path-root.der");
    assert_eq!(output.exit_code, 1, "{}", output.json);
    let error = &output.json["results"][0]["error"];
    assert_eq!(error["code"], "certificate_chain_invalid", "{error}");
    assert_eq!(error["details"]["reason"], "malformed_extension", "{error}");
    assert_eq!(error["details"]["extension"], "2.5.29.17", "{error}");
}

#[test]
fn intermediate_with_malformed_basic_constraints_is_passed_over_and_reported() {
    // PATH-013: the candidate the path goes around is still reported.
    let input = "good-path-ca-malformed-bc-first.exe";
    selected(input, "fixtures/path-root.der", &["leaf", "issuer", "root"]);
    let arguments = path_arguments("fixtures/path-root.der");
    let held = certificate_reports(&verify_library_as(input, &arguments).unwrap());
    let embedded = held["embedded_certificates"].as_array().unwrap();
    let marked: Vec<_> = embedded
        .iter()
        .filter(|c| c.get("undecoded_extensions").is_some())
        .collect();
    assert_eq!(marked.len(), 1, "{held}");
    undecoded(
        marked[0],
        "basic_constraints",
        "2.5.29.19",
        "malformed_extension",
    );
    let chain = held["chain"].as_array().unwrap();
    assert_eq!(chain.len(), 3);
    for certificate in chain {
        assert!(certificate.get("undecoded_extensions").is_none());
        assert_ne!(certificate["sha256"], marked[0]["sha256"]);
    }
    // The answer's path names the same certificates.
    let output = run(input, "fixtures/path-root.der");
    let path = &output.json["results"][0]["signatures"][0]["path"];
    for (named, held) in path.as_array().unwrap().iter().zip(chain) {
        assert_eq!(named["sha256"], held["sha256"]);
    }
}

/// `report` marks the extension `oid` as one it could not decode: the typed
/// `field` is left out, the reason is given, and the value stays in `extensions`.
fn undecoded(report: &serde_json::Value, field: &str, oid: &str, reason: &str) {
    assert_eq!(
        report["undecoded_extensions"],
        serde_json::json!([{"oid": oid, "reason": reason}]),
        "{report}"
    );
    assert!(report.get(field).is_none(), "{report}");
    let raw = report["extensions"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|e| e["oid"] == oid)
        .count();
    let expected = if reason == "repeated_extension" { 2 } else { 1 };
    assert_eq!(raw, expected, "{report}");
}

const REPORTED_EXTENSIONS: [(&str, &str, &str); 3] = [
    ("bc", "basic_constraints", "2.5.29.19"),
    ("ku", "key_usage", "2.5.29.15"),
    ("eku", "extended_key_usage", "2.5.29.37"),
];

fn integrity_only(input: &str) -> Output {
    let output = run_fixture(
        input,
        &["verify", "--integrity-only", "--time", "1800000000"],
    );
    assert_eq!(output.exit_code, 0, "{input}: {}", output.json);
    output
}

#[test]
fn integrity_only_reports_a_signer_extension_it_cannot_decode() {
    for (label, field, oid) in REPORTED_EXTENSIONS {
        let held = integrity_only_reports(&format!("bad-path-leaf-malformed-{label}.exe"));
        undecoded(&held["certificate"], field, oid, "malformed_extension");
        // The two fields the defect does not touch are still decoded.
        for (_, other, _) in REPORTED_EXTENSIONS {
            assert_eq!(
                held["certificate"].get(other).is_none(),
                other == field,
                "{label} {other}"
            );
        }
    }
    let held = integrity_only_reports("bad-path-leaf-repeated-eku.exe");
    let signer = &held["certificate"];
    undecoded(
        signer,
        "extended_key_usage",
        "2.5.29.37",
        "repeated_extension",
    );
}

#[test]
fn integrity_only_reports_an_embedded_certificate_extension_it_cannot_decode() {
    let mut inputs: Vec<_> = REPORTED_EXTENSIONS
        .iter()
        .map(|(label, field, oid)| {
            let input = format!("bad-path-ca-malformed-{label}.exe");
            (input, *field, *oid, "malformed_extension")
        })
        .collect();
    inputs.push((
        "bad-path-ca-repeated-bc.exe".into(),
        "basic_constraints",
        "2.5.29.19",
        "repeated_extension",
    ));
    for (input, field, oid, reason) in inputs {
        let held = integrity_only_reports(&input);
        assert!(held["certificate"].is_object());
        assert!(held["certificate"].get("undecoded_extensions").is_none());
        let embedded = held["embedded_certificates"].as_array().unwrap();
        assert_eq!(embedded.len(), 2, "{input}");
        undecoded(&embedded[1], field, oid, reason);
    }
}

#[test]
fn well_formed_certificate_report_has_no_undecoded_extensions_field() {
    let held = integrity_only_reports("good-path-basic.exe");
    assert!(held["certificate"].get("undecoded_extensions").is_none());
    assert!(held["certificate"]["basic_constraints"].is_object());
}

#[test]
fn malformed_duplicate_is_not_blamed_for_an_untrusted_root() {
    let output = run(
        "good-path-ca-malformed-first.exe",
        "fixtures/path-other-root.der",
    );
    assert_eq!(output.exit_code, 1, "{}", output.json);
    let error = &output.json["results"][0]["error"];
    assert_eq!(error["code"], "untrusted_root", "{error}");
    assert_eq!(error["stage"], "certificate_chain", "{error}");
    assert!(error["details"].get("reason").is_none(), "{error}");
}

#[test]
fn integrity_only_builds_no_path_so_a_malformed_signer_extension_verifies() {
    // PATH-013 judges path certificates; integrity-only builds no path, as
    // OpenSSL checks no extension without path verification.
    let output = run_fixture(
        "bad-path-leaf-malformed-ski.exe",
        &["verify", "--integrity-only", "--time", "1800000000"],
    );
    assert_eq!(output.exit_code, 0, "{}", output.json);
    assert_eq!(output.json["results"][0]["policy"]["trust"], "none");
    assert_eq!(output.json["results"][0]["signatures"][0]["verified"], true);
}

#[test]
fn malformed_intermediate_is_reported_before_its_revocation() {
    // As OpenSSL's verify_chain runs check_extensions before
    // check_revocation; crl-path-root-revoked-issuer.crl revokes the CA's
    // serial, which the malformed CA shares.
    let output = run_fixture(
        "bad-path-ca-malformed-ski.exe",
        &[
            "verify",
            "--no-system-roots",
            "--roots",
            "fixtures/path-root.der",
            "--time",
            "1800000000",
            "--crl",
            "fixtures/path-issuer.crl",
            "--crl",
            "fixtures/crl-path-root-revoked-issuer.crl",
        ],
    );
    assert_eq!(output.exit_code, 1, "{}", output.json);
    let error = &output.json["results"][0]["error"];
    assert_eq!(error["code"], "certificate_chain_invalid", "{error}");
    assert_eq!(error["details"]["reason"], "malformed_extension", "{error}");
}

#[test]
fn malformed_ca_is_not_blamed_for_an_untrusted_root() {
    let output = run(
        "bad-path-ca-malformed-ski.exe",
        "fixtures/path-other-root.der",
    );
    assert_eq!(output.exit_code, 1, "{}", output.json);
    let error = &output.json["results"][0]["error"];
    assert_eq!(error["code"], "untrusted_root", "{error}");
    assert!(error["details"].get("reason").is_none(), "{error}");
}

#[test]
fn malformed_candidate_outranks_a_missing_key_cert_sign() {
    let output = run("bad-path-ca-ku-and-malformed.exe", "fixtures/path-root.der");
    assert_eq!(output.exit_code, 1, "{}", output.json);
    let error = &output.json["results"][0]["error"];
    assert_eq!(error["code"], "certificate_chain_invalid", "{error}");
    assert_eq!(error["details"]["reason"], "malformed_extension", "{error}");
    assert_eq!(error["details"]["extension"], "2.5.29.14", "{error}");
}

#[test]
fn malformed_ca_of_an_unrelated_chain_is_not_blamed() {
    let output = run(
        "bad-path-unrelated-malformed-issuer.exe",
        "fixtures/path-root.der",
    );
    assert_eq!(output.exit_code, 1, "{}", output.json);
    let error = &output.json["results"][0]["error"];
    assert_eq!(error["code"], "untrusted_root", "{error}");
    assert!(error["details"].get("reason").is_none(), "{error}");
}

/// Returns the error, for checks particular to the format.
fn extension_of_another_format_fails_the_path(
    input: &str,
    reason: &str,
    extension: &str,
) -> serde_json::Value {
    let output = run_fixture(
        input,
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
    assert_eq!(output.exit_code, 1, "{}", output.json);
    let error = &output.json["results"][0]["error"];
    assert_eq!(error["code"], "certificate_chain_invalid", "{error}");
    assert_eq!(error["stage"], "certificate_chain", "{error}");
    assert_eq!(error["details"]["reason"], reason, "{error}");
    assert_eq!(error["details"]["extension"], extension, "{error}");
    error.clone()
}

#[test]
fn malformed_extension_in_an_rdp_signer_fails_the_path() {
    extension_of_another_format_fails_the_path(
        "bad-rdp-malformed-eku.rdp",
        "malformed_extension",
        "2.5.29.37",
    );
}

#[test]
fn malformed_extension_in_a_tsa_certificate_fails_the_path() {
    let mut blamed = std::collections::BTreeMap::new();
    for (input, extension) in [
        ("tsa-malformed-ski.exe", "2.5.29.14"),
        ("tsa-malformed-bc.exe", "2.5.29.19"),
        ("tsa-malformed-ku.exe", "2.5.29.15"),
        ("tsa-malformed-eku.exe", "2.5.29.37"),
        // A countersignature's TSA certificate is judged by the same rule,
        // before TSA-003's usage check: not `invalid_eku` at `timestamp`.
        ("tsa-counter-malformed-eku.exe", "2.5.29.37"),
    ] {
        let error =
            extension_of_another_format_fails_the_path(input, "malformed_extension", extension);
        // The timestamp signer is blamed, and its report is the error's. Its
        // own failure is judged before any usage (PATH-013), TSA-003's
        // included: the helper's code and reason checks fail on TSA-003's
        // `invalid_eku` or `invalid_key_usage`, and the error has no usage
        // detail.
        let details = &error["details"];
        assert_eq!(
            details["certificate"]["subject"], "CN=rssig test TSA",
            "{input}: {details}"
        );
        let sha256 = details["certificate_sha256"].as_str().unwrap_or_default();
        assert_eq!(sha256.len(), 64, "{input}: {details}");
        assert_eq!(
            details["certificate"]["sha256"], sha256,
            "{input}: {details}"
        );
        for usage in ["required_eku", "lifetime_signing", "signing_time"] {
            assert!(details.get(usage).is_none(), "{input}: {details}");
        }
        blamed.insert(input, sha256.to_owned());
    }
    // The countersignature carries the RFC 3161 fixture's TSA certificate,
    // and it is that certificate which is blamed.
    assert_eq!(
        blamed["tsa-counter-malformed-eku.exe"], blamed["tsa-malformed-eku.exe"],
        "{blamed:?}"
    );
}

/// PATH-013 builds no path under `--integrity-only`, so a timestamp signer
/// whose basicConstraints, keyUsage, extKeyUsage or subjectKeyIdentifier does
/// not decode verifies, in an RFC 3161 token or a countersignature. Its
/// report marks the first three, which it decodes, and not the
/// subjectKeyIdentifier, which it does not (PATH-015).
#[test]
fn integrity_only_tsa_with_malformed_extension_verifies_and_reports_the_extension() {
    const FIELDS: [(&str, &str); 3] = [
        ("2.5.29.19", "basic_constraints"),
        ("2.5.29.15", "key_usage"),
        ("2.5.29.37", "extended_key_usage"),
    ];
    for (input, kind, undecoded) in [
        ("tsa-malformed-bc.exe", "rfc3161", Some("2.5.29.19")),
        ("tsa-malformed-ku.exe", "rfc3161", Some("2.5.29.15")),
        ("tsa-malformed-eku.exe", "rfc3161", Some("2.5.29.37")),
        (
            "tsa-counter-malformed-eku.exe",
            "pkcs9_countersignature",
            Some("2.5.29.37"),
        ),
        ("tsa-malformed-ski.exe", "rfc3161", None),
    ] {
        let output = run_fixture(
            input,
            &["verify", "--integrity-only", "--time", "1800000000"],
        );
        assert_eq!(output.exit_code, 0, "{input}: {}", output.json);
        assert_eq!(output.json["results"][0]["policy"]["trust"], "none");
        let signature = &output.json["results"][0]["signatures"][0];
        let timestamp = &signature["timestamp"];
        assert_eq!(timestamp["kind"], kind, "{input}: {timestamp}");
        assert_eq!(
            timestamp["signer"]["subject"], "CN=rssig test TSA",
            "{input}"
        );
        let held = integrity_only_reports(input);
        let certificate = &held["timestamp"]["certificate"];
        assert_eq!(
            certificate["sha256"], timestamp["signer"]["sha256"],
            "{input}"
        );
        assert_eq!(
            certificate["subject"]["display"], "CN=rssig test TSA",
            "{input}"
        );
        // Only the undecoded extension's field is left out (LIB-T012); the
        // others decode. None is written as null.
        for (oid, field) in FIELDS {
            let value = certificate.get(field);
            assert!(
                !value.is_some_and(serde_json::Value::is_null),
                "{input}: {field} null"
            );
            assert_eq!(
                value.is_none(),
                undecoded == Some(oid),
                "{input}: {field}: {certificate}"
            );
        }
        match undecoded {
            Some(oid) => assert_eq!(
                certificate["undecoded_extensions"],
                serde_json::json!([{"oid": oid, "reason": "malformed_extension"}]),
                "{input}: {certificate}"
            ),
            None => assert!(
                certificate.get("undecoded_extensions").is_none(),
                "{input}: {certificate}"
            ),
        }
    }
}

/// PATH-006 before TIME-002: a lifetime signer issued after its signing time
/// with a critical unfamiliar extension is reported for the extension, not
/// `certificate_not_yet_valid` at the signing time.
#[test]
fn unknown_critical_extension_is_reported_before_a_lifetime_signing_time() {
    let error = extension_of_another_format_fails_the_path(
        "time-lifetime-before-not-before-critical-extension.exe",
        "unknown_critical_extension",
        "1.2.3.4.5",
    );
    let details = &error["details"];
    for usage in ["required_eku", "lifetime_signing", "signing_time"] {
        assert!(details.get(usage).is_none(), "{details}");
    }
    // Without the extension the same signer fails at its signing time, so
    // the order is what is pinned.
    let output = run_fixture(
        "time-lifetime-before-not-before.exe",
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
    let error = &output.json["results"][0]["error"];
    assert_eq!(error["code"], "certificate_not_yet_valid", "{error}");
    assert_eq!(error["details"]["lifetime_signing"], true, "{error}");
}

#[test]
fn unknown_critical_extension_in_an_rdp_signer_fails_the_path() {
    // PATH-006: RDP's `verify_trust` calls the signer's check before its
    // usage search.
    let error = extension_of_another_format_fails_the_path(
        "bad-rdp-critical-sct.rdp",
        "unknown_critical_extension",
        SCT_LIST,
    );
    let details = &error["details"];
    assert_eq!(
        details["certificate"]["sha256"], details["certificate_sha256"],
        "{details}"
    );
}

/// PATH-006 judges a path only: integrity-only verification builds none, so
/// a signer or a timestamp signer with a critical SCT list verifies, as
/// OpenSSL checks no extension without path verification (PATH-013).
#[test]
fn unknown_critical_extension_is_not_judged_without_a_path() {
    for input in [
        "bad-path-leaf-critical-sct.exe",
        "tsa-critical-sct.exe",
        "tsa-counter-critical-sct.exe",
    ] {
        let output = run_fixture(
            input,
            &["verify", "--integrity-only", "--time", "1800000000"],
        );
        assert_eq!(output.exit_code, 0, "{input}: {}", output.json);
        assert_eq!(output.json["results"][0]["policy"]["trust"], "none");
        let held = integrity_only_reports(input);
        let certificate = if input.starts_with("tsa-") {
            &held["timestamp"]["certificate"]
        } else {
            &held["certificate"]
        };
        // The extension is reported, critical, and not marked undecoded.
        let extensions = certificate["extensions"].as_array().unwrap();
        assert!(
            extensions
                .iter()
                .any(|e| e["oid"] == SCT_LIST && e["critical"] == true),
            "{input}: {certificate}"
        );
        assert!(certificate.get("undecoded_extensions").is_none(), "{input}");
    }
}

#[test]
fn repeated_extension_in_an_rdp_signer_fails_the_path() {
    extension_of_another_format_fails_the_path(
        "bad-rdp-repeated-eku.rdp",
        "repeated_extension",
        "2.5.29.37",
    );
}

/// RDP-T005: with no configured root, an RDP signer reports `untrusted_root`
/// before its EKU is read, as every other format does (PATH-013, PATH-014,
/// PATH-006, PATH-001), whatever its extKeyUsage holds, with revocation off
/// or on (PATH-T017).
#[test]
fn rdp_signer_eku_without_a_configured_root_is_untrusted() {
    for revocation in [
        &["--no-revocation"][..],
        &["--crl", "fixtures/good.crl"][..],
    ] {
        for input in [
            "bad-rdp-malformed-eku.rdp",
            "bad-rdp-repeated-eku.rdp",
            "bad-rdp-critical-sct.rdp",
            "bad-rdp-no-eku.rdp",
            "bad-rdp-eku.rdp",
        ] {
            let mut args = vec!["verify", "--no-system-roots"];
            args.extend_from_slice(revocation);
            args.extend_from_slice(&["--time", "1800000000"]);
            let output = run_fixture(input, &args);
            assert_eq!(
                output.exit_code, 1,
                "{input} {revocation:?}: {}",
                output.json
            );
            let error = &output.json["results"][0]["error"];
            assert_eq!(
                error["code"], "untrusted_root",
                "{input} {revocation:?}: {error}"
            );
            assert_eq!(
                error["stage"], "certificate_chain",
                "{input} {revocation:?}: {error}"
            );
            assert!(
                error["details"].get("reason").is_none(),
                "{input} {revocation:?}: {error}"
            );
        }
    }
}

#[test]
fn repeated_extension_in_a_tsa_certificate_fails_the_path() {
    extension_of_another_format_fails_the_path(
        "tsa-repeated-ski.exe",
        "repeated_extension",
        "2.5.29.14",
    );
}

#[test]
fn unknown_critical_extension_in_a_tsa_certificate_fails_the_path() {
    // PATH-006: a timestamp signer goes through the signer's check too, in
    // an RFC 3161 token and in a countersignature, before TSA-003.
    let mut blamed = Vec::new();
    for input in ["tsa-critical-sct.exe", "tsa-counter-critical-sct.exe"] {
        let error = extension_of_another_format_fails_the_path(
            input,
            "unknown_critical_extension",
            SCT_LIST,
        );
        let details = &error["details"];
        assert_eq!(
            details["certificate"]["subject"], "CN=rssig test TSA",
            "{input}: {details}"
        );
        let sha256 = details["certificate_sha256"].as_str().unwrap();
        assert_eq!(
            details["certificate"]["sha256"], sha256,
            "{input}: {details}"
        );
        for usage in ["required_eku", "lifetime_signing", "signing_time"] {
            assert!(details.get(usage).is_none(), "{input}: {details}");
        }
        blamed.push(sha256.to_owned());
    }
    // Both forms carry the same TSA certificate, and it is the one blamed.
    assert_eq!(blamed[0], blamed[1]);
    // Judged before TSA-003: without an extKeyUsage it is still the
    // extension that is reported, not `invalid_eku` at `timestamp`.
    let error = extension_of_another_format_fails_the_path(
        "tsa-critical-sct-eku-missing.exe",
        "unknown_critical_extension",
        SCT_LIST,
    );
    let tsa = &error["details"]["certificate"];
    assert_eq!(tsa["subject"], "CN=rssig test TSA", "{tsa}");
    let tsa = named_by_the_error(
        "tsa-critical-sct-eku-missing.exe",
        "root.der",
        &["good.crl"],
    );
    assert!(tsa.extended_key_usage().unwrap().is_none());
}

#[test]
fn bad_path_pathlen() {
    rejected(
        "bad-path-pathlen.exe",
        "fixtures/path-root.der",
        ErrorCode::CertificateChainInvalid,
        Stage::CertificateChain,
        "a path is longer than a certificate's pathLenConstraint allows",
    );
}

#[test]
fn bad_path_name_outside() {
    rejected(
        "bad-path-name-outside.exe",
        "fixtures/path-root.der",
        ErrorCode::CertificateChainInvalid,
        Stage::CertificateChain,
        "violates a name constraint",
    );
}

#[test]
fn bad_path_name_excluded() {
    rejected(
        "bad-path-name-excluded.exe",
        "fixtures/path-root.der",
        ErrorCode::CertificateChainInvalid,
        Stage::CertificateChain,
        "violates a name constraint",
    );
}

#[test]
fn bad_path_wrong_key() {
    rejected(
        "bad-path-wrong-key.exe",
        "fixtures/path-root.der",
        ErrorCode::CertificateChainInvalid,
        Stage::CertificateChain,
        "does not verify under its issuer's public key",
    );
}

#[test]
fn good_path_leaf_no_bc() {
    selected(
        "good-path-leaf-no-bc.exe",
        "fixtures/path-root.der",
        &["leaf-no-bc", "issuer", "root"],
    );
}

#[test]
fn good_path_leaf_no_ku() {
    selected(
        "good-path-leaf-no-ku.exe",
        "fixtures/path-root.der",
        &["leaf-no-ku", "issuer", "root"],
    );
}

#[test]
fn good_path_leaf_noncritical() {
    selected(
        "good-path-leaf-noncritical.exe",
        "fixtures/path-root.der",
        &["leaf-noncritical", "issuer", "root"],
    );
}

#[test]
fn good_path_ca_noncritical() {
    selected(
        "good-path-ca-noncritical.exe",
        "fixtures/path-root.der",
        &["leaf", "ca-noncritical", "root"],
    );
}

#[test]
fn good_path_ca_no_ku() {
    selected(
        "good-path-ca-no-ku.exe",
        "fixtures/path-root.der",
        &["leaf", "ca-no-ku", "root"],
    );
}

#[test]
fn good_path_ca_good_eku() {
    selected(
        "good-path-ca-good-eku.exe",
        "fixtures/path-root.der",
        &["leaf", "ca-good-eku", "root"],
    );
}

#[test]
fn bad_path_ca_eku() {
    rejected(
        "bad-path-ca-eku.exe",
        "fixtures/path-root.der",
        ErrorCode::InvalidEku,
        Stage::CertificateChain,
        "does not list the required purpose 1.3.6.1.5.5.7.3.3",
    );
}

/// PATH-T044: the CA's only purpose is the required one with its last arc
/// left open, which webpki's decoder reads as the required purpose. It is no
/// OID, so it is reported by its octets, with no `oid` (and no `null`).
#[test]
fn bad_path_ca_eku_open_arc() {
    let output = run("bad-path-ca-eku-open-arc.exe", "fixtures/path-root.der");
    assert_eq!(output.exit_code, 1, "{}", output.json);
    let error = &output.json["results"][0]["error"];
    assert_eq!(error["code"], "invalid_eku", "{error}");
    assert_eq!(error["stage"], "certificate_chain", "{error}");
    assert_eq!(
        error["message"],
        "certificate chain validation failed: a certificate's extKeyUsage does not list the \
         required purpose 1.3.6.1.5.5.7.3.3 (it lists (not an OID))",
        "{error}"
    );
    assert_eq!(
        error["details"]["failure"], "required_eku_not_found",
        "{error}"
    );
    assert_eq!(
        error["details"]["present_ekus"],
        serde_json::json!([{"hex": "2b0601050507030381"}]),
        "{error}"
    );
}

/// PATH-033 (ALG-T008): an embedded certificate with an OID that is no DER OID
/// is no certificate rssig reads, though x509-cert decoded it and a report
/// named the OID by what const-oid read (a subject's `55 04 80 03`, a padded
/// arc, as commonName, or a second keyUsage): the file is `malformed_cms` at
/// `cms`.
fn refused_oid(input: &str) -> serde_json::Value {
    let output = run(input, "fixtures/path-root.der");
    assert_eq!(output.exit_code, 1, "{}", output.json);
    let error = &output.json["results"][0]["error"];
    assert_eq!(error["code"], "malformed_cms", "{error}");
    assert_eq!(error["stage"], "cms", "{error}");
    // x509-cert's own refusal follows, and names the byte it read.
    assert!(
        error["detail"]
            .as_str()
            .unwrap()
            .starts_with("invalid embedded certificate: "),
        "{error}"
    );
    no_verified_signature(&output.json["results"][0]);
    error.clone()
}

/// PATH-033 (ALG-T008): an OID that x509-cert decodes and is no DER OID is
/// refused by rssig's own check, `malformed OID`.
fn refused_misread_oid(input: &str) {
    let error = refused_oid(input);
    assert_eq!(
        error["detail"], "invalid embedded certificate: malformed OID",
        "{error}"
    );
}

/// PATH-033 (ALG-T008): a valid DER OID const-oid refuses stays a refused
/// certificate: the verdict is as it was before PATH-033, `malformed_cms`.
#[test]
fn a_valid_oid_const_oid_refuses_refuses_the_embedded_certificate() {
    for class in ["short", "long", "root-2", "six-octet-arc"] {
        refused_oid(&format!("bad-cert-oid-{class}.exe"));
    }
}

#[test]
fn bad_path_leaf_name_oid_padded() {
    refused_misread_oid("bad-path-leaf-name-oid-padded.exe");
}

#[test]
fn bad_path_ca_extension_oid_padded() {
    refused_misread_oid("bad-path-ca-extension-oid-padded.exe");
}

/// PATH-033 (ALG-T008): a valid DER OID whose arc is 2^32 or more, which
/// const-oid cuts to 32 bits and prints as another OID, is read as written: the
/// file verifies, as it did, and the report names the OID that is in it, not
/// the one const-oid prints (2.5.29.14 here), nor classifies it by that.
#[test]
fn good_path_ca_extension_oid_wide_arc() {
    let held = path_reports(
        "good-path-ca-extension-oid-wide-arc.exe",
        "fixtures/path-root.der",
    );
    let ca = &held["embedded_certificates"][1];
    let ids: Vec<&str> = ca["extensions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["oid"].as_str().unwrap())
        .collect();
    assert_eq!(
        ids,
        [
            "2.5.29.14",
            "2.5.29.35",
            "2.5.29.15",
            "2.5.29.19",
            "2.5.29.4294967310"
        ],
        "{ca}"
    );
}

/// PATH-033: the same for a name attribute's type, `55 04 90 80 80 80 03`
/// (2.5.4.4294967299, which const-oid prints as commonName): the signer's
/// `common_names` and the attribute's short name are not taken from it.
#[test]
fn good_path_leaf_name_oid_wide_arc() {
    let output = run(
        "good-path-leaf-name-oid-wide-arc.exe",
        "fixtures/path-root.der",
    );
    assert_eq!(output.exit_code, 0, "{}", output.json);
    let held = path_reports(
        "good-path-leaf-name-oid-wide-arc.exe",
        "fixtures/path-root.der",
    );
    let subject = &held["certificate"]["subject"];
    assert_eq!(
        subject["common_names"],
        serde_json::json!(["SEC-06 publisher"]),
        "{subject}"
    );
    // The name as a string writes the type from its octets too, in the
    // certificate's report and where the answer names the signer.
    let display = "2.5.4.4294967299=#0c0477696465,CN=SEC-06 publisher";
    assert_eq!(subject["display"], display, "{subject}");
    assert_eq!(
        output.json["results"][0]["signatures"][0]["signer"]["subject"], display,
        "{}",
        output.json
    );
    let attribute = &subject["rdns"][1][0];
    assert_eq!(attribute["oid"], "2.5.4.4294967299", "{attribute}");
    assert!(attribute.get("name").is_none(), "{attribute}");
}

/// PATH-033 (ALG-T008): a purpose of the CA's extKeyUsage written with a padded
/// arc (`2b 06 01 05 05 07 03 80 08`, which const-oid read as timeStamping) is
/// no OID: the path is judged by the purposes' octets and verifies, and the
/// report lists the extension as one it cannot decode instead of naming a
/// purpose that is not in the file or writing an empty `oid`.
#[test]
fn good_path_ca_eku_padded_purpose() {
    let held = path_reports(
        "good-path-ca-eku-padded-purpose.exe",
        "fixtures/path-root.der",
    );
    let ca = &held["embedded_certificates"][1];
    assert!(ca.get("extended_key_usage").is_none(), "{ca}");
    assert_eq!(
        ca["undecoded_extensions"],
        serde_json::json!([{"oid": "2.5.29.37", "reason": "malformed_extension"}]),
        "{ca}"
    );
}

/// PATH-007 (PATH-T054, owner's answer): a signer without an extKeyUsage
/// verifies when no certificate on its path, the configured root included,
/// carries one, as Microsoft's Authenticode specification states.
#[test]
fn good_path_leaf_no_eku() {
    selected(
        "good-path-leaf-no-eku.exe",
        "fixtures/path-root.der",
        &["leaf-no-eku", "issuer", "root"],
    );
    // The report tells this signer from one that lists code signing: its
    // certificate has no `extended_key_usage`, where good-path-basic.exe's
    // lists code signing; both report `required_eku` code signing.
    let signer = |input: &str| {
        let arguments = path_arguments("fixtures/path-root.der");
        let verification = verify_library_as(input, &arguments).unwrap();
        let signature = first_verified(&verification);
        assert_eq!(
            signature.path().unwrap().required_eku().oid,
            "1.3.6.1.5.5.7.3.3"
        );
        certificate_report(signature.signer())
    };
    assert!(
        signer("good-path-leaf-no-eku.exe")
            .get("extended_key_usage")
            .is_none()
    );
    assert_eq!(
        signer("good-path-basic.exe")["extended_key_usage"]["usages"][0]["oid"],
        "1.3.6.1.5.5.7.3.3"
    );
}

/// The error for a signer without an extKeyUsage whose chain carries one:
/// at `certificate`, naming the certificate that carries it.
fn chain_carries_eku(output: &Output, carrier: &str) {
    let error = &output.json["results"][0]["error"];
    assert_eq!(error["details"]["reason"], "chain_carries_eku", "{error}");
    let bytes = std::fs::read(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures")
            .join(carrier),
    )
    .unwrap();
    assert_eq!(
        error["details"]["certificate_sha256"],
        format!("{:x}", Sha256::digest(&bytes)),
        "{error}"
    );
}

/// PATH-T054: a signer without an extKeyUsage under an issuer whose
/// extKeyUsage lists codeSigning; the chain is not free of EKUs.
#[test]
fn signer_without_eku_under_an_issuer_with_eku_is_rejected() {
    rejected(
        "bad-path-leaf-no-eku-ca-eku.exe",
        "fixtures/path-root.der",
        ErrorCode::InvalidEku,
        Stage::Certificate,
        "lacks required EKU",
    );
    chain_carries_eku(
        &run("bad-path-leaf-no-eku-ca-eku.exe", "fixtures/path-root.der"),
        "path-ca-good-eku.der",
    );
}

/// PATH-T054: a signer without an extKeyUsage, its issuer without one, and
/// the configured root re-issued with an extKeyUsage that lists codeSigning:
/// the root is part of the chain (owner's answer).
#[test]
fn signer_without_eku_under_a_root_with_eku_is_rejected() {
    rejected(
        "good-path-leaf-no-eku.exe",
        "fixtures/path-root-eku.der",
        ErrorCode::InvalidEku,
        Stage::Certificate,
        "lacks required EKU",
    );
    chain_carries_eku(
        &run("good-path-leaf-no-eku.exe", "fixtures/path-root-eku.der"),
        "path-root-eku.der",
    );
}

/// PATH-T054: the search goes on past a path that carries an EKU (PATH-009):
/// the issuer with an extKeyUsage is offered first, the one without second,
/// and the path through the second is the one accepted.
#[test]
fn search_goes_on_past_an_issuer_with_eku_for_a_signer_without_one() {
    selected(
        "good-path-leaf-no-eku-eku-issuer-first.exe",
        "fixtures/path-root.der",
        &["leaf-no-eku", "issuer", "root"],
    );
}

/// PATH-T054: an issuer whose extKeyUsage omits code signing is rejected by
/// the path builder's own EKU check, at `certificate_chain`, for a signer
/// without an EKU too; beside an issuer that lists code signing the two
/// rejections rank alike, and the first offered decides.
#[test]
fn signer_without_eku_under_an_issuer_whose_eku_omits_code_signing() {
    for input in [
        "bad-path-leaf-no-eku-ca-server-eku.exe",
        "bad-path-leaf-no-eku-ca-server-eku-first.exe",
    ] {
        rejected(
            input,
            "fixtures/path-root.der",
            ErrorCode::InvalidEku,
            Stage::CertificateChain,
            "does not list the required purpose",
        );
        let output = run(input, "fixtures/path-root.der");
        assert_eq!(
            output.json["results"][0]["error"]["details"]["failure"],
            "required_eku_not_found"
        );
    }
    rejected(
        "bad-path-leaf-no-eku-ca-eku-first.exe",
        "fixtures/path-root.der",
        ErrorCode::InvalidEku,
        Stage::Certificate,
        "lacks required EKU",
    );
    chain_carries_eku(
        &run(
            "bad-path-leaf-no-eku-ca-eku-first.exe",
            "fixtures/path-root.der",
        ),
        "path-ca-good-eku.der",
    );
}

/// PATH-T054: the EKU-free rule is judged before rssig's other path checks:
/// an issuer that lists code signing and lacks keyCertSign is reported for
/// its EKU, not as `invalid_key_usage` (PATH-008).
#[test]
fn chain_carrying_an_eku_is_reported_before_a_missing_key_cert_sign() {
    rejected(
        "bad-path-leaf-no-eku-ca-eku-no-cert-sign.exe",
        "fixtures/path-root.der",
        ErrorCode::InvalidEku,
        Stage::Certificate,
        "lacks required EKU",
    );
    let output = run(
        "bad-path-leaf-no-eku-ca-eku-no-cert-sign.exe",
        "fixtures/path-root.der",
    );
    assert_eq!(
        output.json["results"][0]["error"]["details"]["reason"],
        "chain_carries_eku"
    );
}

/// PATH-T054: a root's extKeyUsage of any purpose carries one for a signer
/// without one.
#[test]
fn a_root_eku_of_any_purpose_counts_as_an_eku() {
    for root in ["path-root-server-eku.der", "path-root-eku-not-oids.der"] {
        chain_carries_eku(
            &run("good-path-leaf-no-eku.exe", &format!("fixtures/{root}")),
            root,
        );
    }
}

/// PATH-T054: Microsoft's Application Policies extension is no extKeyUsage
/// (owner, PR #290): a signer without an extKeyUsage verifies when it, its
/// issuer or the root carries Application Policies and nothing carries an
/// extKeyUsage.
#[test]
fn application_policies_is_not_an_eku() {
    for (input, root) in [
        (
            "good-path-leaf-app-policies-no-eku.exe",
            "fixtures/path-root.der",
        ),
        (
            "good-path-leaf-no-eku-ca-app-policies.exe",
            "fixtures/path-root.der",
        ),
        (
            "good-path-leaf-no-eku.exe",
            "fixtures/path-root-app-policies.der",
        ),
    ] {
        let output = run(input, root);
        assert_eq!(output.exit_code, 0, "{input} {root} {}", output.json);
        assert_eq!(output.json["results"][0]["policy"]["trust"], "roots");
        assert_eq!(output.json["results"][0]["signatures"][0]["verified"], true);
    }
}

/// PATH-T054: a root's extKeyUsage restricts its key (owner, PR #290), so a
/// path that reaches that key through an embedded cross-certificate, issued
/// by another configured root that carries none, carries one too, in either
/// order of the roots. Under path-other-root.der alone, or beside
/// path-root.der, the same path verifies.
#[test]
fn a_cross_certificate_of_a_root_key_with_an_eku_carries_one() {
    let run_under = |roots: &[&str]| {
        let mut arguments = vec!["verify", "--no-system-roots"];
        for root in roots {
            arguments.extend(["--roots", root]);
        }
        arguments.extend([
            "--time",
            "1800000000",
            "--crl",
            "fixtures/path-root.crl",
            "--crl",
            "fixtures/path-issuer.crl",
            "--crl",
            "fixtures/path-other-root.crl",
        ]);
        run_fixture("path-leaf-no-eku-cross-root.exe", &arguments)
    };
    for roots in [
        ["fixtures/path-other-root.der", "fixtures/path-root-eku.der"],
        ["fixtures/path-root-eku.der", "fixtures/path-other-root.der"],
    ] {
        let output = run_under(&roots);
        assert_eq!(output.exit_code, 1, "{roots:?} {}", output.json);
        chain_carries_eku(&output, "path-root-eku.der");
    }
    for roots in [
        &["fixtures/path-other-root.der"][..],
        &["fixtures/path-other-root.der", "fixtures/path-root.der"],
    ] {
        let output = run_under(roots);
        assert_eq!(output.exit_code, 0, "{roots:?} {}", output.json);
    }
}

/// PATH-T054: an issuer whose extKeyUsage lists nothing fails the builder's
/// own check, which ranks above the EKU-free rejection: it decides though
/// it is offered second.
#[test]
fn an_empty_eku_outranks_a_chain_that_carries_one() {
    rejected(
        "bad-path-leaf-no-eku-ca-eku-then-ca-empty-eku.exe",
        "fixtures/path-root.der",
        ErrorCode::InvalidEku,
        Stage::CertificateChain,
        "extKeyUsage lists no purpose",
    );
    let output = run(
        "bad-path-leaf-no-eku-ca-eku-then-ca-empty-eku.exe",
        "fixtures/path-root.der",
    );
    assert_eq!(
        output.json["results"][0]["error"]["details"]["failure"],
        "empty_eku_extension"
    );
}

/// PATH-T054: the rule is every Authenticode format's but MSIX/AppX's
/// (PATH-T063), MSI's included.
#[test]
fn msi_signer_without_eku_follows_the_authenticode_rule() {
    selected(
        "msi-good-path-leaf-no-eku.msi",
        "fixtures/path-root.der",
        &["leaf-no-eku", "issuer", "root"],
    );
    rejected(
        "msi-bad-path-leaf-no-eku-ca-eku.msi",
        "fixtures/path-root.der",
        ErrorCode::InvalidEku,
        Stage::Certificate,
        "lacks required EKU",
    );
    chain_carries_eku(
        &run(
            "msi-bad-path-leaf-no-eku-ca-eku.msi",
            "fixtures/path-root.der",
        ),
        "path-ca-good-eku.der",
    );
}

/// PATH-T054: the EKU-free rule is judged before revocation, as the path
/// builder's own EKU check of an intermediate is: a path whose root carries
/// an EKU is `invalid_eku` though its issuer is revoked, where under
/// path-root.der the same files are `certificate_revoked`.
#[test]
fn chain_carrying_an_eku_is_reported_before_a_revoked_issuer() {
    let run_under = |root: &str| {
        run_fixture(
            "good-path-leaf-no-eku.exe",
            &[
                "verify",
                "--no-system-roots",
                "--roots",
                root,
                "--time",
                "1800000000",
                "--crl",
                "fixtures/crl-path-root-revoked-issuer.crl",
                "--crl",
                "fixtures/path-issuer.crl",
            ],
        )
    };
    let output = run_under("fixtures/path-root-eku.der");
    assert_eq!(output.exit_code, 1, "{}", output.json);
    assert_eq!(output.json["results"][0]["error"]["code"], "invalid_eku");
    chain_carries_eku(&output, "path-root-eku.der");
    let output = run_under("fixtures/path-root.der");
    assert_eq!(output.exit_code, 1, "{}", output.json);
    assert_eq!(
        output.json["results"][0]["error"]["code"], "certificate_revoked",
        "{}",
        output.json
    );
}

/// PATH-T054: a root with an extKeyUsage closes the path through every root
/// of its key, whatever its name and name constraints, which make other
/// anchors of one without: path-root-constrained.der alone takes the signer,
/// beside path-root-eku.der it does not, in either order; nor does
/// path-root.der beside its key under another name with an extKeyUsage, in
/// either order.
#[test]
fn a_root_with_an_eku_closes_every_root_of_its_key() {
    selected(
        "good-path-leaf-no-eku.exe",
        "fixtures/path-root-constrained.der",
        &["leaf-no-eku", "issuer", "root-constrained"],
    );
    for roots in [
        [
            "fixtures/path-root-eku.der",
            "fixtures/path-root-constrained.der",
        ],
        [
            "fixtures/path-root-constrained.der",
            "fixtures/path-root-eku.der",
        ],
    ] {
        let output = run_fixture(
            "good-path-leaf-no-eku.exe",
            &[
                "verify",
                "--no-system-roots",
                "--roots",
                roots[0],
                "--roots",
                roots[1],
                "--time",
                "1800000000",
                "--crl",
                "fixtures/path-root.crl",
                "--crl",
                "fixtures/path-issuer.crl",
            ],
        );
        assert_eq!(output.exit_code, 1, "{roots:?} {}", output.json);
        chain_carries_eku(&output, "path-root-eku.der");
    }
    for roots in [
        [
            "fixtures/path-root.der",
            "fixtures/path-root-other-name-eku.der",
        ],
        [
            "fixtures/path-root-other-name-eku.der",
            "fixtures/path-root.der",
        ],
    ] {
        let output = run_fixture(
            "good-path-leaf-no-eku.exe",
            &[
                "verify",
                "--no-system-roots",
                "--roots",
                roots[0],
                "--roots",
                roots[1],
                "--time",
                "1800000000",
                "--crl",
                "fixtures/path-root.crl",
                "--crl",
                "fixtures/path-issuer.crl",
            ],
        );
        assert_eq!(output.exit_code, 1, "{roots:?} {}", output.json);
        chain_carries_eku(&output, "path-root-other-name-eku.der");
    }
}

/// PATH-T054: with revocation off the roots are read for an EKU all the
/// same: a root with one closes the path, alone and beside a constrained
/// root of its key.
#[test]
fn roots_are_read_for_an_eku_with_revocation_off() {
    for roots in [
        &["fixtures/path-root-eku.der"][..],
        &[
            "fixtures/path-root-constrained.der",
            "fixtures/path-root-eku.der",
        ],
    ] {
        let mut arguments = vec!["verify", "--no-system-roots"];
        for root in roots {
            arguments.extend(["--roots", root]);
        }
        arguments.extend(["--time", "1800000000", "--no-revocation"]);
        let output = run_fixture("good-path-leaf-no-eku.exe", &arguments);
        assert_eq!(output.exit_code, 1, "{roots:?} {}", output.json);
        chain_carries_eku(&output, "path-root-eku.der");
    }
}

/// PATH-T054: with two configured roots that are one anchor (one subject,
/// key and no constraints), one with an extKeyUsage and one without, the
/// anchor carries one, in either order: no root choice opens the path.
#[test]
fn an_anchor_any_of_whose_roots_carries_an_eku_carries_one() {
    for roots in [
        ["fixtures/path-root.der", "fixtures/path-root-eku.der"],
        ["fixtures/path-root-eku.der", "fixtures/path-root.der"],
    ] {
        let output = run_fixture(
            "good-path-leaf-no-eku.exe",
            &[
                "verify",
                "--no-system-roots",
                "--roots",
                roots[0],
                "--roots",
                roots[1],
                "--time",
                "1800000000",
                "--crl",
                "fixtures/path-root.crl",
                "--crl",
                "fixtures/path-issuer.crl",
            ],
        );
        assert_eq!(output.exit_code, 1, "{roots:?} {}", output.json);
        let error = &output.json["results"][0]["error"];
        assert_eq!(error["code"], "invalid_eku", "{error}");
        assert_eq!(error["stage"], "certificate", "{error}");
        chain_carries_eku(&output, "path-root-eku.der");
    }
}

#[test]
fn bad_path_ca_ku() {
    rejected(
        "bad-path-ca-ku.exe",
        "fixtures/path-root.der",
        ErrorCode::InvalidKeyUsage,
        Stage::CertificateChain,
        "lacks keyCertSign",
    );
}

/// PATH-025: two issuers of one name and key, both expired, fail with
/// validity errors of one rank; the search reports the one it tried first,
/// whichever of the two is embedded first.
#[test]
fn equally_ranked_expired_issuers_report_the_first() {
    for (input, not_after) in [
        ("bad-path-ca-expired-earlier-first.exe", 1_799_999_998u64),
        ("bad-path-ca-expired-later-first.exe", 1_799_999_999),
    ] {
        let output = run(input, "fixtures/path-root.der");
        assert_eq!(output.exit_code, 1, "{input}: {}", output.json);
        let error = output.failure();
        assert_eq!(error.code, ErrorCode::CertificateExpired, "{input}");
        assert_eq!(error.stage, Stage::CertificateChain, "{input}");
        assert_eq!(error.details()["not_after"], not_after, "{input}");
        assert_eq!(
            error.details()["validation_time"],
            1_800_000_000u64,
            "{input}"
        );
    }
}

/// PATH-035: the cross path's CA lacks keyCertSign and the issuer the search
/// follows finds no root (only the other root is configured), so the
/// search's final failure is an unknown issuer; it is reported as the
/// missing keyCertSign, in either embedded order, naming that CA beside the
/// signer.
/// The same file with keyCertSign on the cross certificate verifies
/// (`good_path_cross_other_root`).
#[test]
fn path_without_key_cert_sign_beside_an_unknown_issuer_is_invalid_key_usage() {
    const CROSS_WITHOUT_CERT_SIGN: &str =
        "43ad8968b2c78e1dbb474cd3274f12298f6c57fe679f5197f5076f0d11036eb4";
    for input in [
        "crl-path-cross-no-cert-sign.exe",
        "bad-path-cross-no-cert-sign-last.exe",
    ] {
        rejected(
            input,
            "fixtures/path-other-root.der",
            ErrorCode::InvalidKeyUsage,
            Stage::CertificateChain,
            "intermediate certificate KeyUsage lacks keyCertSign",
        );
        let output = run(input, "fixtures/path-other-root.der");
        let details = &output.failure().details();
        let leaf = std::fs::read(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/path-leaf.der"),
        )
        .unwrap();
        let leaf_sha256 = format!("{:x}", Sha256::digest(&leaf));
        assert_eq!(details["certificate"]["sha256"], leaf_sha256, "{input}");
        assert_eq!(
            details["certificate_sha256"], CROSS_WITHOUT_CERT_SIGN,
            "{input}"
        );
        for key in ["failure", "reason"] {
            assert!(!details.contains_key(key), "{input}: {key}");
        }
    }
}

#[test]
fn good_path_pathlen() {
    selected(
        "good-path-pathlen.exe",
        "fixtures/path-root.der",
        &["leaf", "lower", "upper", "root"],
    );
}

#[test]
fn good_path_name_good() {
    selected(
        "good-path-name-good.exe",
        "fixtures/path-root.der",
        &["dns-good", "constrained", "root"],
    );
}

#[test]
fn good_path_wrong_key_first() {
    selected(
        "good-path-wrong-key-first.exe",
        "fixtures/path-root.der",
        &["leaf", "issuer", "root"],
    );
}

#[test]
fn good_path_wrong_key_last() {
    selected(
        "good-path-wrong-key-last.exe",
        "fixtures/path-root.der",
        &["leaf", "issuer", "root"],
    );
}

#[test]
fn good_path_cross_first() {
    selected(
        "good-path-cross-first.exe",
        "fixtures/path-root.der",
        &["leaf", "issuer", "root"],
    );
}

#[test]
fn good_path_cross_last() {
    selected(
        "good-path-cross-last.exe",
        "fixtures/path-root.der",
        &["leaf", "issuer", "root"],
    );
}

#[test]
fn good_path_cycle_escape() {
    selected(
        "good-path-cycle-escape.exe",
        "fixtures/path-root.der",
        &["leaf", "issuer", "root"],
    );
}

#[test]
fn good_path_cycle_escape_reversed() {
    selected(
        "good-path-cycle-escape-reversed.exe",
        "fixtures/path-root.der",
        &["leaf", "issuer", "root"],
    );
}

#[test]
fn good_path_ca_ku_first() {
    selected(
        "good-path-ca-ku-first.exe",
        "fixtures/path-root.der",
        &["leaf", "issuer", "root"],
    );
}

#[test]
fn good_path_ca_ku_last() {
    selected(
        "good-path-ca-ku-last.exe",
        "fixtures/path-root.der",
        &["leaf", "issuer", "root"],
    );
}

#[test]
fn bad_path_cross_untrusted() {
    rejected(
        "bad-path-cross-untrusted.exe",
        "fixtures/path-root.der",
        ErrorCode::UntrustedRoot,
        Stage::CertificateChain,
        "no issuer chains the signer certificate to a configured trust anchor",
    );
}

#[test]
fn bad_path_cycle() {
    rejected(
        "bad-path-cycle.exe",
        "fixtures/path-root.der",
        ErrorCode::UntrustedRoot,
        Stage::CertificateChain,
        "no issuer chains the signer certificate to a configured trust anchor",
    );
}

#[test]
fn bad_path_cycle_reversed() {
    rejected(
        "bad-path-cycle-reversed.exe",
        "fixtures/path-root.der",
        ErrorCode::UntrustedRoot,
        Stage::CertificateChain,
        "no issuer chains the signer certificate to a configured trust anchor",
    );
}

#[test]
fn good_path_cross_other_root() {
    selected(
        "good-path-cross-first.exe",
        "fixtures/path-other-root.der",
        &["leaf", "cross", "other-root"],
    );
}

#[test]
fn good_path_root_expired() {
    selected(
        "good-path-basic.exe",
        "fixtures/path-root-expired.der",
        &["leaf", "issuer", "root-expired"],
    );
}

#[test]
fn good_path_root_profile() {
    selected(
        "good-path-basic.exe",
        "fixtures/path-root-profile.der",
        &["leaf", "issuer", "root-profile"],
    );
    // The case rests on a non-CA profile that still permits cRLSign, so that
    // only PATH-011 decides it (CRL-015).
    use x509_cert::ext::pkix::{BasicConstraints, KeyUsage, KeyUsages};
    let root = fixture_certificate("path-root-profile.der").tbs_certificate;
    let (_, constraints) = root.get::<BasicConstraints>().unwrap().unwrap();
    assert!(!constraints.ca);
    let (_, usage) = root.get::<KeyUsage>().unwrap().unwrap();
    assert_eq!(usage.0, KeyUsages::DigitalSignature | KeyUsages::CRLSign);
}

#[test]
fn good_path_root_name() {
    selected(
        "good-path-root-name.exe",
        "fixtures/path-root-constrained.der",
        &["dns-good", "issuer", "root-constrained"],
    );
}

#[test]
fn bad_path_root_name() {
    rejected(
        "good-path-root-name.exe",
        "fixtures/path-root-denied.der",
        ErrorCode::CertificateChainInvalid,
        Stage::CertificateChain,
        "violates a name constraint",
    );
}

/// A builder failure for `input` under `roots`: `certificate_chain_invalid`
/// at `certificate_chain`, with `message` after the builder's prefix and
/// `details.failure` `failure`.
fn builder_failure(input: &str, roots: &str, message: &str, failure: &str) {
    let output = run(input, roots);
    assert_eq!(output.exit_code, 1, "{}", output.json);
    let error = &output.json["results"][0]["error"];
    assert_eq!(error["code"], "certificate_chain_invalid", "{error}");
    assert_eq!(error["stage"], "certificate_chain", "{error}");
    assert_eq!(
        error["message"],
        format!("certificate chain validation failed: {message}"),
        "{error}"
    );
    assert_eq!(error["details"]["failure"], failure, "{error}");
    no_verified_signature(&output.json["results"][0]);
}

/// `input` under path-root.der with the CRLs of its chain's three keys, each
/// naming its own.
fn run_renewed(input: &str) -> Output {
    let args = [
        "verify",
        "--no-system-roots",
        "--roots",
        "fixtures/path-root.der",
        "--time",
        "1800000000",
        "--crl",
        "fixtures/path-root-akid.crl",
        "--crl",
        "fixtures/path-issuer-akid.crl",
        "--crl",
        "fixtures/path-issuer-old-akid.crl",
    ];
    run_fixture(input, &args)
}

/// PATH-004, PATH-005 (PATH-T036): a self-issued issuer, a CA's new key
/// certified by its old one, stands below an old key whose pathLenConstraint
/// is 0, and below one that excludes the CA's own name.
#[test]
fn good_path_self_issued_issuer_is_exempt() {
    for input in [
        "good-path-self-issued-pathlen.exe",
        "good-path-self-issued-name-excluded.exe",
    ] {
        let output = run_renewed(input);
        expect_success(&output);
        let path = &output.json["results"][0]["signatures"][0]["path"];
        assert_eq!(path.as_array().unwrap().len(), 4, "{input}");
    }
}

/// PATH-005 (PATH-T036): the signer is judged self-issued or not.
#[test]
fn bad_path_self_issued_signer_is_not_exempt() {
    let output = run_renewed("bad-path-self-issued-signer-name-excluded.exe");
    assert_eq!(output.exit_code, 1, "{}", output.json);
    let error = &output.json["results"][0]["error"];
    assert_eq!(error["code"], "certificate_chain_invalid", "{error}");
    assert_eq!(
        error["details"]["failure"], "name_constraint_violation",
        "{error}"
    );
    no_verified_signature(&output.json["results"][0]);
}

/// PATH-022 (PATH-T036): the signer and its issuer verify under a root that
/// permits both their names or excludes another, and a signer with that other
/// name in its subjectAltName under a root with no constraint.
#[test]
fn good_path_directory_name_within_its_constraints() {
    for (input, root) in [
        ("good-path-basic.exe", "root-directory-permitted"),
        ("good-path-basic.exe", "root-directory-elsewhere-excluded"),
        ("good-path-directory-name.exe", "root"),
    ] {
        let output = run(input, &format!("fixtures/path-{root}.der"));
        assert_eq!(output.exit_code, 0, "{input} {root}: {}", output.json);
        expect_success(&output);
    }
}

/// PATH-022 (PATH-T036): a subject that is not permitted, and a subject and a
/// subjectAltName's directoryName that are excluded, fail.
#[test]
fn bad_path_directory_name_outside_its_constraints() {
    for (input, root) in [
        ("good-path-basic.exe", "issuer-permitted"),
        ("good-path-basic.exe", "excluded"),
        ("good-path-directory-name.exe", "elsewhere-excluded"),
        ("good-path-directory-name.exe", "permitted"),
    ] {
        builder_failure(
            input,
            &format!("fixtures/path-root-directory-{root}.der"),
            "a certificate's name violates a name constraint",
            "name_constraint_violation",
        );
    }
}

/// PATH-023 (PATH-T033): a root whose nameConstraints has an empty subtree
/// list, or none, fails every path through it, though its constraints would
/// otherwise permit the signer (`good_path_root_name`).
#[test]
fn bad_path_root_empty_name_constraints() {
    for root in [
        "fixtures/path-root-empty-permitted.der",
        "fixtures/path-root-empty-excluded.der",
        "fixtures/path-root-no-subtrees.der",
    ] {
        builder_failure(
            "good-path-root-name.exe",
            root,
            "a nameConstraints extension has no subtree list, or an empty one",
            "empty_name_constraints",
        );
    }
}

/// PATH-023: a dNSName constraint with a leading period permits the names below
/// it, as webpki, OpenSSL and Bouncy Castle read `.allowed.invalid`, which the
/// signer's `app.allowed.invalid` is.
#[test]
fn good_path_root_leading_period() {
    accepted(
        "good-path-root-name.exe",
        "fixtures/path-root-leading-period.der",
    );
}

/// PATH-023 (PATH-T033): an intermediate whose permitted and excluded lists
/// are both empty fails the path (`good_path_basic` without them).
#[test]
fn bad_path_ca_empty_subtrees() {
    builder_failure(
        "bad-path-ca-empty-subtrees.exe",
        "fixtures/path-root.der",
        "a nameConstraints extension has no subtree list, or an empty one",
        "empty_name_constraints",
    );
}

/// PATH-022 (PATH-T073): an emailAddress in the signer's subject, with a
/// subjectAltName or without one, and a SmtpUTF8Mailbox in its subjectAltName
/// fail under a root that permits another host's email names or excludes
/// theirs, as an rfc822Name does (PATH-T074).
#[test]
fn bad_path_email_name_under_an_email_constraint() {
    for (input, root) in [
        ("good-path-email-subject.exe", "permitted"),
        ("good-path-email-subject.exe", "excluded"),
        ("good-path-email-subject-dns-name.exe", "excluded"),
        ("good-path-smtp-utf8-mailbox.exe", "permitted"),
        ("good-path-smtp-utf8-mailbox.exe", "excluded"),
        ("good-path-email-name.exe", "permitted"),
        ("good-path-email-name.exe", "excluded"),
    ] {
        builder_failure(
            input,
            &format!("fixtures/path-root-email-{root}.der"),
            "a certificate's name violates a name constraint",
            "name_constraint_violation",
        );
    }
}

/// PATH-022 (PATH-T074): the same signers verify under a root that permits
/// their host's email names or excludes another's.
#[test]
fn good_path_email_name_within_an_email_constraint() {
    for input in [
        "good-path-email-name.exe",
        "good-path-email-subject.exe",
        "good-path-smtp-utf8-mailbox.exe",
    ] {
        for root in ["host-permitted", "elsewhere-excluded"] {
            let output = run(input, &format!("fixtures/path-root-email-{root}.der"));
            assert_eq!(output.exit_code, 0, "{input} {root}: {}", output.json);
            expect_success(&output);
        }
    }
}

/// PATH-022: a signer with a URI in its subjectAltName verifies under a root
/// that permits its host's domain or excludes another host.
#[test]
fn good_path_uri_name_within_a_uri_constraint() {
    for root in ["domain-permitted", "elsewhere-excluded"] {
        let output = run(
            "good-path-uri-name.exe",
            &format!("fixtures/path-root-uri-{root}.der"),
        );
        assert_eq!(output.exit_code, 0, "{root}: {}", output.json);
        expect_success(&output);
    }
}

/// PATH-022: the same signer fails under a root that permits another host or
/// excludes its host's domain.
#[test]
fn bad_path_uri_name_outside_a_uri_constraint() {
    for root in ["permitted", "excluded"] {
        builder_failure(
            "good-path-uri-name.exe",
            &format!("fixtures/path-root-uri-{root}.der"),
            "a certificate's name violates a name constraint",
            "name_constraint_violation",
        );
    }
}

/// PATH-022 (PATH-T073): the same signers verify under a root with no name
/// constraint, or with one of another form, and a signer with no email name
/// verifies under an rfc822Name constraint.
#[test]
fn good_path_email_name_without_an_email_constraint() {
    for (input, root) in [
        ("good-path-email-subject.exe", "path-root.der"),
        (
            "good-path-email-subject-dns-name.exe",
            "path-root-constrained.der",
        ),
        ("good-path-smtp-utf8-mailbox.exe", "path-root.der"),
        ("good-path-basic.exe", "path-root-email-permitted.der"),
    ] {
        let output = run(input, &format!("fixtures/{root}"));
        assert_eq!(output.exit_code, 0, "{input} {root}: {}", output.json);
        expect_success(&output);
        let policy = &output.json["results"][0]["policy"];
        assert_eq!(policy["trust"], "roots", "{input} {root}");
        assert_eq!(policy["revocation"], "crl", "{input} {root}");
        let signature = &output.json["results"][0]["signatures"][0];
        assert_eq!(signature["verified"], true, "{input} {root}");
    }
}

/// PATH-022 (PATH-T073, the owner questions of PR #390): the signer has an
/// email name and its CA two certificates. The path through the first, to a
/// root whose rfc822Name constraint the name breaks, fails before a check
/// that rejects the whole file (CRL-008, or a root whose extKeyUsage or
/// subjectKeyIdentifier does not decode), so the path through the second verifies the file. Without the
/// constraint the first path is chosen and the file is rejected.
#[test]
fn good_path_beside_one_that_breaks_an_email_constraint() {
    let verify = |root: &str, revocation: &[&str]| {
        let mut args = vec![
            "verify",
            "--no-system-roots",
            "--roots",
            root,
            "--roots",
            "fixtures/path-other-root.der",
            "--time",
            "1800000000",
        ];
        args.extend(revocation);
        run_fixture("good-path-rollover-email-subject.exe", &args)
    };
    let crls = [
        "--crl",
        "fixtures/path-root.crl",
        "--crl",
        "fixtures/path-rollover.crl",
        "--crl",
        "fixtures/path-other-root.crl",
    ];
    for (constrained, plain, revocation, message) in [
        (
            "fixtures/path-root-email-excluded.der",
            "fixtures/path-root.der",
            &crls[..],
            "CRLs of two issuers with one name and different keys cannot be told apart: each \
             must name its issuer's key in an authorityKeyIdentifier",
        ),
        (
            "fixtures/path-root-email-excluded-eku-not-oids.der",
            "fixtures/path-root-eku-not-oids.der",
            &["--no-revocation"],
            "configured root extension 2.5.29.37 does not decode",
        ),
        (
            "fixtures/path-root-email-excluded-undecodable-ski.der",
            "fixtures/path-root-undecodable-ski.der",
            &["--no-revocation"],
            "configured root extension 2.5.29.14 does not decode",
        ),
    ] {
        let output = verify(constrained, revocation);
        assert_eq!(output.exit_code, 0, "{constrained}: {}", output.json);
        let output = verify(plain, revocation);
        assert_eq!(output.exit_code, 1, "{plain}: {}", output.json);
        assert_eq!(output.json["results"][0]["error"]["message"], message);
    }
}

/// PATH-036: a signer's own nameConstraints are ignored.
#[test]
fn good_path_signer_name_constraints() {
    accepted(
        "good-path-signer-name-constraints.exe",
        "fixtures/path-root-constrained.der",
    );
}

/// PATH-039: a signer or intermediate that is not self-issued needs no key
/// identifier.
#[test]
fn good_path_missing_key_identifiers() {
    for input in [
        "good-path-leaf-no-aki.exe",
        "good-path-leaf-empty-aki.exe",
        "good-path-ca-no-aki.exe",
        "good-path-ca-no-ski.exe",
    ] {
        accepted(input, "fixtures/path-root.der");
    }
}

/// PATH-039: a self-issued signer that carries no authorityKeyIdentifier fails,
/// though its signatures and chain are otherwise those of `good_path_basic`.
#[test]
fn bad_path_self_issued_signer_without_authority_key_identifier() {
    builder_failure(
        "bad-path-leaf-self-issued-no-aki.exe",
        "fixtures/path-root.der",
        "a self-issued certificate in the path below its root has no authorityKeyIdentifier, or \
         an empty one",
        "missing_authority_key_identifier",
    );
}

/// PATH-039 (PATH-T032): a self-signed signer with neither key identifier,
/// trusted as its own root, is the root at the top of its own path and is
/// not judged.
#[test]
fn good_own_signer_without_key_identifiers() {
    let output = run_fixture(
        "good-path-own-signer-no-key-identifiers.exe",
        &[
            "verify",
            "--no-system-roots",
            "--roots",
            "fixtures/path-own-signer.der",
            "--no-revocation",
            "--time",
            "1800000000",
        ],
    );
    assert_eq!(output.exit_code, 0, "{}", output.json);
    assert_eq!(output.json["results"][0]["policy"]["trust"], "roots");
    let signature = &output.json["results"][0]["signatures"][0];
    assert_eq!(signature["verified"], true, "{signature}");
}

/// PATH-039: what an authorityKeyIdentifier says is not judged. The path is
/// accepted, revocation checked, where it names another certificate than the
/// issuer, has one of the issuer and serial number without the other, or
/// belongs to a self-issued signer that OpenSSL takes as self-signed.
#[test]
fn good_authority_key_identifier_that_openssl_refuses() {
    for input in [
        "good-path-ca-aki-other-issuer.exe",
        "good-path-leaf-aki-issuer-no-serial.exe",
        "good-path-leaf-aki-serial-no-issuer.exe",
        "good-path-leaf-self-issued-aki-own-key.exe",
        "good-path-leaf-self-issued-aki-own-serial.exe",
        "good-path-leaf-self-issued-no-ski.exe",
    ] {
        let output = run_fixture(
            input,
            &[
                "verify",
                "--no-system-roots",
                "--roots",
                "fixtures/path-root.der",
                "--crl",
                "fixtures/path-root.crl",
                "--crl",
                "fixtures/path-issuer.crl",
                "--time",
                "1800000000",
            ],
        );
        assert_eq!(output.exit_code, 0, "{input}: {}", output.json);
        let policy = &output.json["results"][0]["policy"];
        assert_eq!(policy["trust"], "roots", "{input}: {policy}");
        assert_eq!(policy["revocation"], "crl", "{input}: {policy}");
        let signature = &output.json["results"][0]["signatures"][0];
        assert_eq!(signature["verified"], true, "{input}: {signature}");
        assert_eq!(signature["path"].as_array().unwrap().len(), 3, "{input}");
    }
}

/// PATH-045 (PATH-T052): a signer and an intermediate that carry both unique
/// identifiers are read, and the fields decide nothing: the path verifies as
/// `good_path_basic` does, and a CRL that lists the signer still revokes it.
#[test]
fn unique_identifiers_are_read_and_ignored() {
    let output = run("good-path-unique-ids.exe", "fixtures/path-root.der");
    assert_eq!(output.exit_code, 0, "{}", output.json);
    let result = &output.json["results"][0];
    assert_eq!(result["policy"]["trust"], "roots", "{result}");
    assert_eq!(result["signatures"][0]["verified"], true, "{result}");
    let output = run_fixture(
        "good-path-unique-ids.exe",
        &[
            "verify",
            "--no-system-roots",
            "--roots",
            "fixtures/path-root.der",
            "--crl",
            "fixtures/path-root.crl",
            "--crl",
            "fixtures/path-issuer-revoked-leaf.crl",
            "--time",
            "1800000000",
        ],
    );
    assert_eq!(output.exit_code, 1, "{}", output.json);
    let error = &output.json["results"][0]["error"];
    assert_eq!(error["code"], "certificate_revoked", "{error}");
}

/// PATH-020: a CA valid from 1950 and a signer valid from the last second of
/// 1969 are read with those dates, the CRLs still decide, and the certificates
/// given are the file's own.
#[test]
fn a_path_valid_from_before_1970_verifies() {
    let run = |crl: &str| {
        run_fixture(
            "good-path-before-1970.exe",
            &[
                "verify",
                "--no-system-roots",
                "--roots",
                "fixtures/path-root.der",
                "--crl",
                "fixtures/path-root.crl",
                "--crl",
                crl,
                "--time",
                "1800000000",
            ],
        )
    };
    let output = run("fixtures/path-issuer.crl");
    assert_eq!(output.exit_code, 0, "{}", output.json);
    let output = run("fixtures/path-issuer-revoked-leaf.crl");
    assert_eq!(output.exit_code, 1, "{}", output.json);
    let error = &output.json["results"][0]["error"];
    assert_eq!(error["code"], "certificate_revoked", "{error}");

    let file = std::fs::read("tests/fixtures/good-path-before-1970.exe").unwrap();
    let mut stdout = Vec::new();
    let arguments = ["rssig", "parse", "tests/fixtures/good-path-before-1970.exe"];
    let exit = rssig::cli::run_with_writers(arguments, &mut stdout, &mut Vec::new()).unwrap();
    assert_eq!(exit, 0);
    let parsed: Value = serde_json::from_slice(&stdout).unwrap();
    let choices = parsed["results"][0]["signatures"][0]["certificate_choices"]
        .as_array()
        .unwrap();
    let dates: Vec<_> = choices
        .iter()
        .map(|choice| choice["certificate"]["not_before"].as_i64().unwrap())
        .collect();
    assert_eq!(dates, [-1, -631_152_000], "{parsed}");
    for date in [&b"\x17\x0d500101000000Z"[..], b"\x18\x0f19691231235959Z"] {
        assert_eq!(file.windows(date.len()).filter(|at| *at == date).count(), 1);
    }
}

/// PATH-020: a signer whose validity ended before 1970 has expired, and the
/// error gives that date.
#[test]
fn a_signer_that_ended_before_1970_has_expired() {
    let output = run(
        "bad-path-leaf-ended-before-1970.exe",
        "fixtures/path-root.der",
    );
    assert_eq!(output.exit_code, 1, "{}", output.json);
    let error = &output.json["results"][0]["error"];
    assert_eq!(error["code"], "certificate_expired", "{error}");
    assert_eq!(error["details"]["not_after"], -1, "{error}");
}

/// PATH-020, PATH-011: a configured root is read whatever its dates, and they
/// decide nothing.
#[test]
fn a_root_valid_before_1970_is_a_root() {
    let output = run("good-path-basic.exe", "fixtures/path-root-before-1970.der");
    assert_eq!(output.exit_code, 0, "{}", output.json);
}

/// CRL-071: a CRL is read with a date before 1970 and judged by it: issued then,
/// or listing another certificate then, it still clears the signer; past its
/// nextUpdate it has expired; and a listing revokes whichever of its dates is
/// from then. An error gives the date.
#[test]
fn a_crl_dated_before_1970_is_judged_by_its_dates() {
    for (crl, code) in [
        ("issued", None),
        ("revoked-other", None),
        ("next-update", Some("crl_expired")),
        ("revoked-leaf", Some("certificate_revoked")),
        ("revoked-leaf-invalid", Some("certificate_revoked")),
    ] {
        let output = run_fixture(
            "good-path-basic.exe",
            &[
                "verify",
                "--no-system-roots",
                "--roots",
                "fixtures/path-root.der",
                "--crl",
                "fixtures/path-root.crl",
                "--crl",
                &format!("fixtures/crl-issuer-{crl}-before-1970.crl"),
                "--time",
                "1800000000",
            ],
        );
        let exit = u8::from(code.is_some());
        assert_eq!(output.exit_code, exit, "{crl}: {}", output.json);
        let error = &output.json["results"][0]["error"];
        assert_eq!(error["code"].as_str(), code, "{crl}: {error}");
        let details = &error["details"];
        match crl {
            "next-update" => {
                assert_eq!(details["crl"]["this_update"], -631_152_000, "{error}");
                assert_eq!(details["crl"]["next_update"], -1, "{error}");
            }
            "revoked-leaf" => {
                let entry = &details["crl_entries"][0];
                assert_eq!(entry["revocation_time"], -631_152_000, "{error}");
            }
            _ => {}
        }
    }
}

/// PATH-045 (PATH-T052): a unique identifier with a bit set among its unused
/// bits is not DER, and the signer that carries it is not read.
#[test]
fn a_unique_identifier_that_is_not_der_fails_the_path() {
    let output = run(
        "bad-path-leaf-unique-id-unused-bits.exe",
        "fixtures/path-root.der",
    );
    assert_eq!(output.exit_code, 1, "{}", output.json);
    let error = &output.json["results"][0]["error"];
    assert_eq!(error["code"], "certificate_chain_invalid", "{error}");
    assert_eq!(error["stage"], "certificate_chain", "{error}");
    assert_eq!(
        error["message"], "invalid signer certificate: a certificate is not valid DER",
        "{error}"
    );
    // PATH-016, PATH-042: as any path failure, but for its words.
    let details = &error["details"];
    assert_eq!(details["failure"], "bad_der", "{error}");
    assert_eq!(details["required_eku"], "1.3.6.1.5.5.7.3.3", "{error}");
    assert_eq!(details["certificate"]["sha256"].as_str().unwrap().len(), 64);
}

/// PATH-039: nor does a timestamp's TSA or an RDP signer: each is its good
/// fixture's signer without its authorityKeyIdentifier.
#[test]
fn good_tsa_and_rdp_signers_without_authority_key_identifier() {
    for input in ["tsa-no-aki.exe", "good-rdp-no-aki.rdp"] {
        let output = run_fixture(
            input,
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
        assert_eq!(output.exit_code, 0, "{input}: {}", output.json);
        assert_eq!(output.json["results"][0]["signatures"][0]["verified"], true);
    }
}

/// PATH-007 and RDP-003: anyExtendedKeyUsage in a signer neither stands for
/// the usage asked for nor spoils it.
#[test]
fn any_extended_key_usage_counts_only_beside_the_usage() {
    let path = ["path-root.der", "path-root.crl", "path-issuer.crl"];
    let rdp = ["root.der", "good.crl"];
    for (input, trust, accepted) in [
        ("good-path-leaf-code-signing-any-eku.exe", &path[..], true),
        ("bad-path-leaf-any-eku.exe", &path, false),
        ("good-rdp-server-auth-any-eku.rdp", &rdp, true),
        ("bad-rdp-any-eku.rdp", &rdp, false),
    ] {
        let files: Vec<_> = trust.iter().map(|f| format!("fixtures/{f}")).collect();
        let mut arguments = vec!["verify", "--no-system-roots", "--time", "1800000000"];
        arguments.extend(["--roots", &files[0]]);
        for crl in &files[1..] {
            arguments.extend(["--crl", crl]);
        }
        let output = run_fixture(input, &arguments);
        let result = &output.json["results"][0];
        if accepted {
            assert_eq!(output.exit_code, 0, "{input}: {}", output.json);
            assert_eq!(result["policy"]["trust"], "roots", "{input}");
            assert_eq!(result["policy"]["revocation"], "crl", "{input}");
            assert_eq!(result["signatures"][0]["verified"], true, "{input}");
        } else {
            assert_eq!(output.exit_code, 1, "{input}: {}", output.json);
            assert_eq!(result["error"]["code"], "invalid_eku", "{input}");
            assert_eq!(result["error"]["stage"], "certificate", "{input}");
        }
    }
}

/// PATH-017, PATH-046 and PATH-047: rules RFC 5280 gives the issuer of a certificate
/// and rssig does not judge. Each signer verifies, revocation checked.
#[test]
fn good_signers_outside_the_issuers_profile() {
    for input in [
        "good-path-leaf-cert-sign.exe",
        "good-path-leaf-serial-zero.exe",
        "good-path-leaf-san-no-subject.exe",
        "good-path-leaf-san-underscore.exe",
        "good-path-leaf-san-ip-as-dns.exe",
    ] {
        let output = run_fixture(
            input,
            &[
                "verify",
                "--no-system-roots",
                "--roots",
                "fixtures/path-root.der",
                "--crl",
                "fixtures/path-root.crl",
                "--crl",
                "fixtures/path-issuer.crl",
                "--time",
                "1800000000",
            ],
        );
        assert_eq!(output.exit_code, 0, "{input}: {}", output.json);
        let policy = &output.json["results"][0]["policy"];
        assert_eq!(policy["trust"], "roots", "{input}: {policy}");
        assert_eq!(policy["revocation"], "crl", "{input}: {policy}");
        let signature = &output.json["results"][0]["signatures"][0];
        assert_eq!(signature["verified"], true, "{input}: {signature}");
    }
}

#[test]
fn good_path_root_selection() {
    selected(
        "good-path-root-name.exe",
        "fixtures/path-roots-alternative.pem",
        &["dns-good", "issuer", "root-constrained"],
    );
}

/// The intermediate a policy fixture embeds beside its signer, as an
/// integrity-only run reports it.
fn embedded_issuer(input: &str) -> serde_json::Value {
    let integrity = verify_library_integrity(input, 1_800_000_000).unwrap();
    let signature = first_verified(&integrity);
    let signer = signature.signer().sha256();
    let embedded: Vec<_> = signature
        .certificates()
        .iter()
        .filter(|c| c.sha256() != signer)
        .collect();
    assert_eq!(embedded.len(), 1, "{input}");
    certificate_report(embedded[0])
}

/// PATH-027: each policy fixture verifies through its issuer, or fails for
/// the rule it names (that each pair differs in one extension is
/// `each_policy_pair_differs_in_one_extension_of_one_certificate`'s).
#[test]
fn certificate_policies_decide_the_path() {
    for (input, reason) in [
        ("good-path-policy-require-explicit-leaf-policy.exe", None),
        (
            "bad-path-policy-require-explicit.exe",
            Some("no_valid_policy"),
        ),
        (
            "good-path-policy-require-explicit-critical-leaf-policy.exe",
            None,
        ),
        (
            "bad-path-policy-require-explicit-critical.exe",
            Some("no_valid_policy"),
        ),
        (
            "bad-path-policy-require-explicit-critical-other-policy.exe",
            Some("no_valid_policy"),
        ),
        ("good-path-policy-mapping-critical.exe", None),
        (
            "bad-path-policy-mapping-critical-unmapped.exe",
            Some("no_valid_policy"),
        ),
        (
            "bad-path-policy-mapping-critical-any-policy.exe",
            Some("any_policy_mapped"),
        ),
        ("good-path-policy-inhibit-any-critical.exe", None),
        (
            "bad-path-policy-inhibit-any-critical-leaf-any.exe",
            Some("no_valid_policy"),
        ),
        ("good-path-policy-critical-policies.exe", None),
        ("good-path-policy-leaf-critical-policies.exe", None),
        ("good-path-policy-node-cap.exe", None),
        (
            "bad-path-policy-node-cap-exceeded.exe",
            Some("policy_tree_limit"),
        ),
    ] {
        let output = run(input, "fixtures/path-root.der");
        match reason {
            None => {
                expect_success(&output);
                let chain = &output.success().signatures[0].path;
                assert_eq!(chain.len(), 3, "{input}");
                assert_eq!(
                    chain[1].sha256.as_str(),
                    embedded_issuer(input)["sha256"],
                    "{input}"
                );
            }
            Some(reason) => {
                assert_eq!(output.exit_code, 1, "{input}: {}", output.json);
                let error = output.failure();
                assert_eq!(error.code, ErrorCode::CertificateChainInvalid, "{input}");
                assert_eq!(error.stage, Stage::CertificateChain, "{input}");
                assert_eq!(error.details()["reason"], reason, "{input}");
                assert_eq!(error.details()["required_eku"], "1.3.6.1.5.5.7.3.3");
                assert!(error.details()["certificate"].is_object(), "{input}");
            }
        }
    }
}

/// The extensions of a policy fixture's signer and issuer, as
/// `(certificate, oid, critical, value)`, from an integrity-only run.
fn policy_extensions(input: &str) -> std::collections::BTreeSet<(String, String, bool, String)> {
    let held = integrity_only_reports(input);
    let signer = held["certificate"]["sha256"].clone();
    let mut out = std::collections::BTreeSet::new();
    for cert in held["embedded_certificates"].as_array().unwrap() {
        let role = if cert["sha256"] == signer {
            "signer"
        } else {
            "issuer"
        };
        for extension in cert["extensions"].as_array().unwrap() {
            out.insert((
                role.to_string(),
                extension["oid"].as_str().unwrap().to_string(),
                extension["critical"].as_bool().unwrap(),
                extension["value_der_hex"].as_str().unwrap().to_string(),
            ));
        }
    }
    out
}

/// Each good policy fixture and the bad one beside it differ in one
/// extension of one certificate: the pair isolates the rule it pins. A bad
/// one with no good twin is paired with the bad one it was built from.
#[test]
fn each_policy_pair_differs_in_one_extension_of_one_certificate() {
    for (good, bad) in [
        ("require-explicit-leaf-policy", "require-explicit"),
        (
            "require-explicit-critical-leaf-policy",
            "require-explicit-critical",
        ),
        (
            "require-explicit-critical-leaf-policy",
            "require-explicit-critical-other-policy",
        ),
        ("mapping-critical", "mapping-critical-unmapped"),
        ("mapping-critical", "mapping-critical-any-policy"),
        ("inhibit-any-critical", "inhibit-any-critical-leaf-any"),
        ("node-cap", "node-cap-exceeded"),
        ("require-explicit-critical", "empty-policy-constraints"),
        ("critical-policies", "critical-then-malformed-bc"),
        ("two-policies", "repeated-policy"),
        ("two-policies", "repeated-any-policy"),
        ("leaf-two-policies", "leaf-repeated-policy"),
    ] {
        let named = |label: &str| {
            let good = format!("good-path-policy-{label}.exe");
            if std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/fixtures")
                .join(&good)
                .exists()
            {
                good
            } else {
                format!("bad-path-policy-{label}.exe")
            }
        };
        let good_set = policy_extensions(&named(good));
        let bad_set = policy_extensions(&format!("bad-path-policy-{bad}.exe"));
        let differing: std::collections::BTreeSet<(String, String)> = good_set
            .symmetric_difference(&bad_set)
            .map(|(role, oid, ..)| (role.clone(), oid.clone()))
            .collect();
        assert_eq!(differing.len(), 1, "{good} / {bad}: {differing:?}");
    }
}

/// PATH-030: an anyPolicy mapping names the intermediate that carries it,
/// and the node cap names its limits.
#[test]
fn a_policy_failure_names_the_rule_and_the_certificate() {
    let input = "bad-path-policy-mapping-critical-any-policy.exe";
    let output = run(input, "fixtures/path-root.der");
    let error = output.failure();
    assert_eq!(error.details()["extension"], "2.5.29.33");
    assert_eq!(
        error.details()["certificate_sha256"],
        embedded_issuer(input)["sha256"]
    );
    assert_eq!(
        error.message,
        "certificate policies: a policyMappings maps anyPolicy"
    );
    let output = run(
        "bad-path-policy-node-cap-exceeded.exe",
        "fixtures/path-root.der",
    );
    let error = output.failure();
    assert!(!error.details().contains_key("certificate_sha256"));
    assert_eq!(
        error.message,
        "certificate policies: the policy tree exceeds 1000 nodes or its search's 100000 steps"
    );
}

/// PATH-028: a policy extension that does not decode fails the path in the
/// intermediate and in the signer, named as PATH-013 names a malformed
/// extension.
#[test]
fn a_policy_extension_that_does_not_decode_names_its_certificate() {
    for (input, in_signer) in [
        ("bad-path-policy-malformed-policies.exe", false),
        ("bad-path-policy-bad-qualifier.exe", false),
        ("bad-path-policy-leaf-malformed-policies.exe", true),
    ] {
        let output = run(input, "fixtures/path-root.der");
        let error = output.failure();
        assert_eq!(error.details()["reason"], "malformed_extension", "{input}");
        assert_eq!(error.details()["extension"], "2.5.29.32", "{input}");
        let named = if in_signer {
            error.details()["certificate"]["sha256"].clone()
        } else {
            embedded_issuer(input)["sha256"].clone()
        };
        assert_eq!(error.details()["certificate_sha256"], named, "{input}");
        assert_eq!(
            error.message, "certificate extension 2.5.29.32 does not decode",
            "{input}"
        );
    }
    // A policyConstraints that DER reads, but empty, says so.
    let output = run(
        "bad-path-policy-empty-policy-constraints.exe",
        "fixtures/path-root.der",
    );
    let error = output.failure();
    assert_eq!(error.details()["reason"], "malformed_extension");
    assert_eq!(
        error.message,
        "certificate extension 2.5.29.36 is an empty SEQUENCE"
    );
}

/// PATH-028 (PATH-T042): a certificatePolicies that names a policy twice,
/// anyPolicy included, fails the path in the intermediate and in the signer,
/// as one that does not decode; the same intermediate naming two policies
/// verifies.
#[test]
fn a_certificate_policies_that_names_a_policy_twice_fails_the_path() {
    expect_success(&run(
        "good-path-policy-two-policies.exe",
        "fixtures/path-root.der",
    ));
    expect_success(&run(
        "good-path-policy-leaf-two-policies.exe",
        "fixtures/path-root.der",
    ));
    for (input, in_signer) in [
        ("bad-path-policy-repeated-policy.exe", false),
        ("bad-path-policy-repeated-any-policy.exe", false),
        ("bad-path-policy-leaf-repeated-policy.exe", true),
    ] {
        let output = run(input, "fixtures/path-root.der");
        let error = output.failure();
        assert_eq!(error.code, ErrorCode::CertificateChainInvalid, "{input}");
        assert_eq!(error.stage, Stage::CertificateChain, "{input}");
        assert_eq!(error.details()["reason"], "malformed_extension", "{input}");
        assert_eq!(error.details()["extension"], "2.5.29.32", "{input}");
        assert_eq!(
            error.message, "certificate extension 2.5.29.32 names a policy twice",
            "{input}"
        );
        let named = if in_signer {
            error.details()["certificate"]["sha256"].clone()
        } else {
            embedded_issuer(input)["sha256"].clone()
        };
        assert_eq!(error.details()["certificate_sha256"], named, "{input}");
    }
}

/// PATH-038 (PATH-T060): a cRLDistributionPoints whose point has neither a
/// distributionPoint nor a cRLIssuer, or a cRLIssuer that holds no name,
/// fails the path in the signer and in the intermediate, reported as an
/// extension that does not decode and naming its certificate; the same
/// certificate whose point holds a cRLIssuer alone verifies.
#[test]
fn bad_path_distribution_point_without_a_name() {
    for who in ["leaf", "ca"] {
        expect_success(&run(
            &format!("good-path-{who}-crldp-crl-issuer-only.exe"),
            "fixtures/path-root.der",
        ));
        for form in ["empty-point", "empty-crl-issuer"] {
            let input = format!("bad-path-{who}-crldp-{form}.exe");
            let output = run(&input, "fixtures/path-root.der");
            let error = output.failure();
            assert_eq!(error.code, ErrorCode::CertificateChainInvalid, "{input}");
            assert_eq!(error.stage, Stage::CertificateChain, "{input}");
            assert_eq!(error.details()["reason"], "malformed_extension", "{input}");
            assert_eq!(error.details()["extension"], "2.5.29.31", "{input}");
            assert_eq!(
                error.message,
                "certificate extension 2.5.29.31 has a distribution point with neither a \
                 distributionPoint nor a cRLIssuer name",
                "{input}"
            );
            let named = if who == "leaf" {
                error.details()["certificate"]["sha256"].clone()
            } else {
                embedded_issuer(&input)["sha256"].clone()
            };
            assert_eq!(error.details()["certificate_sha256"], named, "{input}");
        }
    }
}

/// PATH-013 (PATH-T071): a certificate whose cRLDistributionPoints or
/// authorityKeyIdentifier holds a field twice or out of order fails the path,
/// reported as an extension that does not decode and naming its certificate.
#[test]
fn bad_path_extension_field_repeated_or_out_of_order() {
    for (input, extension, in_signer) in [
        ("bad-path-leaf-crldp-name-repeated.exe", "2.5.29.31", true),
        (
            "bad-path-leaf-crldp-name-repeated-after-reasons.exe",
            "2.5.29.31",
            true,
        ),
        ("bad-path-leaf-aki-key-after-issuer.exe", "2.5.29.35", true),
        ("bad-path-ca-aki-key-repeated.exe", "2.5.29.35", false),
    ] {
        let output = run(input, "fixtures/path-root.der");
        let error = output.failure();
        assert_eq!(error.code, ErrorCode::CertificateChainInvalid, "{input}");
        assert_eq!(error.stage, Stage::CertificateChain, "{input}");
        assert_eq!(error.details()["reason"], "malformed_extension", "{input}");
        assert_eq!(error.details()["extension"], extension, "{input}");
        assert_eq!(
            error.message,
            format!("certificate extension {extension} does not decode"),
            "{input}"
        );
        let named = if in_signer {
            error.details()["certificate"]["sha256"].clone()
        } else {
            embedded_issuer(input)["sha256"].clone()
        };
        assert_eq!(error.details()["certificate_sha256"], named, "{input}");
    }
}

/// PATH-013 (PATH-T069): an extension with a directoryName that is no Unicode
/// text fails the path, in the signer and in a configured root beside a clean
/// copy, and is not read without a path.
#[test]
fn bad_path_extension_with_a_name_that_is_no_unicode_text() {
    let signer = |input: &str| {
        run(input, "fixtures/path-root.der").failure().details()["certificate"]["sha256"].clone()
    };
    let (san, aki, crldp) = (
        "bad-path-leaf-san-name-not-utf8.exe",
        "bad-path-leaf-aki-name-bmp-odd-length.exe",
        "bad-path-leaf-crldp-name-bmp-surrogate.exe",
    );
    for (input, extension, named) in [
        (san, "2.5.29.17", signer(san)),
        (aki, "2.5.29.35", signer(aki)),
        (crldp, "2.5.29.31", signer(crldp)),
    ] {
        let output = run(input, "fixtures/path-root.der");
        let error = output.failure();
        assert_eq!(error.code, ErrorCode::CertificateChainInvalid, "{input}");
        assert_eq!(error.stage, Stage::CertificateChain, "{input}");
        assert_eq!(error.details()["reason"], "malformed_extension", "{input}");
        assert_eq!(error.details()["extension"], extension, "{input}");
        assert_eq!(error.details()["certificate_sha256"], named, "{input}");
    }
    expect_success(&run_fixture(
        san,
        &["verify", "--integrity-only", "--time", "1800000000"],
    ));
    for (root, extension, sha256) in [
        (
            "fixtures/path-root-san-name-not-utf8.der",
            "2.5.29.17",
            "8e3f8f8a9c9680fbd527bad0da0c3a4ad8eba7ffdc642437357adc4da63714db",
        ),
        (
            "fixtures/path-root-nc-name-not-utf8.der",
            "2.5.29.30",
            "787f52f2da3da9fcb375f6caa2b7f7427041e0bc7cafd676521479b80cdd0427",
        ),
    ] {
        let output = run_fixture(
            "good-path-basic.exe",
            &[
                "verify",
                "--no-system-roots",
                "--roots",
                "fixtures/path-root.der",
                "--roots",
                root,
                "--no-revocation",
                "--time",
                "1800000000",
            ],
        );
        let error = output.failure();
        assert_eq!(error.details()["reason"], "malformed_extension");
        assert_eq!(error.details()["extension"], extension);
        assert_eq!(error.details()["certificate_sha256"], sha256);
    }
}

/// PATH-T031: a TSA issued by an intermediate with a critical
/// certificatePolicies, shaped like Microsoft Time-Stamp PCA 2010, verifies;
/// one whose certificatePolicies, or its qualifier, does not decode fails,
/// and so does one that names its policy twice (PATH-T042).
#[test]
fn a_tsa_intermediate_with_critical_certificate_policies_verifies() {
    let args = [
        "verify",
        "--no-system-roots",
        "--roots",
        "fixtures/root.der",
        "--no-revocation",
        "--time",
        "1800000000",
    ];
    let output = run_fixture("time-tsa-ca-critical-policies-cps.exe", &args);
    expect_success(&output);
    let verification = verify_library_as("time-tsa-ca-critical-policies-cps.exe", &args).unwrap();
    let timestamp = first_verified(&verification).timestamp().unwrap();
    let chain = timestamp.path().unwrap().certificates();
    assert_eq!(chain.len(), 3);
    assert_eq!(
        output.success().signatures[0]
            .timestamp
            .as_ref()
            .unwrap()
            .path
            .len(),
        3
    );
    let policies = certificate_report(&chain[1])["extensions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["oid"] == "2.5.29.32")
        .unwrap()
        .clone();
    assert_eq!(policies["critical"], true, "{policies}");
    for (input, message) in [
        (
            "time-tsa-ca-critical-policies-malformed.exe",
            "does not decode",
        ),
        (
            "time-tsa-ca-critical-policies-bad-qualifier.exe",
            "does not decode",
        ),
        // PATH-T042: the repeat fails the TSA's chain too.
        (
            "time-tsa-ca-critical-policies-repeated.exe",
            "names a policy twice",
        ),
    ] {
        let output = run_fixture(input, &args);
        let error = output.failure();
        assert_eq!(error.code, ErrorCode::CertificateChainInvalid, "{input}");
        assert_eq!(error.stage, Stage::CertificateChain, "{input}");
        assert_eq!(error.details()["reason"], "malformed_extension", "{input}");
        assert_eq!(error.details()["extension"], "2.5.29.32", "{input}");
        assert_eq!(
            error.message,
            format!("certificate extension 2.5.29.32 {message}"),
            "{input}"
        );
    }
}

/// PATH-031 (LIB-T018): a certificate report holds the bytes the certificate
/// was decoded from. `good-intermediate-explicit-false.exe` carries a signer
/// and an intermediate with `critical FALSE` written out on one extension,
/// and `root-explicit-false.der` is the root the same way: each decodes and
/// re-encodes to other bytes, so a report built from the re-encoding names a
/// certificate no input holds.
#[test]
fn a_certificate_report_holds_the_bytes_the_certificate_was_decoded_from() {
    use rssig_engine::parse::{Pe, SignedData};
    use x509_cert::{
        Certificate,
        der::{Decode, Encode},
    };
    let hex = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
    let digest = |bytes: &[u8]| format!("{:x}", Sha256::digest(bytes));
    let fixtures = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let file = std::fs::read(fixtures.join("good-intermediate-explicit-false.exe")).unwrap();
    let root = std::fs::read(fixtures.join("root-explicit-false.der")).unwrap();
    // The certificates as the input holds them: the signer, the intermediate
    // and the root, found by the public parser and the file as given.
    let pe = Pe::parse(&file).unwrap();
    let signed = SignedData::parse(pe.signature().unwrap()).unwrap();
    let mut held: Vec<Vec<u8>> = signed
        .certificate_choices()
        .iter()
        .map(|choice| choice.as_der().to_vec())
        .collect();
    assert_eq!(held.len(), 2);
    held.push(root);
    // The premise the test rests on: none of them re-encodes to itself, so a
    // report from the re-encoding differs, and each issuer signed the bytes
    // the file holds (PATH-032), so the chain verifies.
    for der in &held {
        let encoded = Certificate::from_der(der).unwrap().to_der().unwrap();
        assert_ne!(&encoded, der, "{}", hex(der));
        assert_eq!(encoded.len() + 3, der.len());
    }
    let reported = |report: &Value, der: &[u8], place: &str| {
        assert_eq!(report["der_hex"], hex(der), "{place}");
        assert_eq!(report["sha256"], digest(der), "{place}");
    };
    // A certificate of the library's result, and the report made of it.
    let held_as = |certificate: &rssig_engine::x509::Certificate, der: &[u8], place: &str| {
        assert_eq!(hex(certificate.der()), hex(der), "{place}");
        assert_eq!(certificate.sha256(), digest(der), "{place}");
        reported(&certificate_report(certificate), der, place);
    };

    // A verified chain: the signer, each embedded certificate, each chain
    // certificate (the root as configured) and the signature's own digest.
    let trusted = [
        "verify",
        "--no-system-roots",
        "--roots",
        "fixtures/root-explicit-false.der",
        "--no-revocation",
        "--time",
        "1800000000",
    ];
    let output = run_fixture("good-intermediate-explicit-false.exe", &trusted);
    expect_success(&output);
    let verification = verify_library_as("good-intermediate-explicit-false.exe", &trusted).unwrap();
    let verified = first_verified(&verification);
    let signature = &output.json["results"][0]["signatures"][0];
    held_as(verified.signer(), &held[0], "signer");
    assert_eq!(signature["signer"]["sha256"], digest(&held[0]));
    let embedded = verified.certificates();
    assert_eq!(embedded.len(), 2);
    for (index, certificate) in embedded.iter().enumerate() {
        held_as(certificate, &held[index], &format!("embedded {index}"));
    }
    let chain = verified.path().unwrap().certificates();
    assert_eq!(chain.len(), 3);
    let named = signature["path"].as_array().unwrap();
    assert_eq!(named.len(), 3);
    for (index, certificate) in chain.iter().enumerate() {
        held_as(certificate, &held[index], &format!("chain {index}"));
        assert_eq!(named[index]["sha256"], digest(&held[index]), "path {index}");
    }
    // The typed result names the same bytes.
    assert_eq!(
        output.success().signatures[0]
            .signer
            .as_ref()
            .unwrap()
            .sha256,
        digest(&held[0])
    );

    // Integrity only reports the signer from the same bytes.
    let output = run_fixture(
        "good-intermediate-explicit-false.exe",
        &["verify", "--integrity-only", "--time", "1800000000"],
    );
    expect_success(&output);
    let signature = &output.json["results"][0]["signatures"][0];
    assert_eq!(signature["signer"]["sha256"], digest(&held[0]));
    let integrity =
        verify_library_integrity("good-intermediate-explicit-false.exe", 1_800_000_000).unwrap();
    held_as(
        first_verified(&integrity).signer(),
        &held[0],
        "integrity-only signer",
    );

    // A failure that names the signer.
    let output = run_fixture(
        "good-intermediate-explicit-false.exe",
        &[
            "verify",
            "--no-system-roots",
            "--roots",
            "fixtures/path-other-root.der",
            "--no-revocation",
            "--time",
            "1800000000",
        ],
    );
    let error = output.failure();
    assert_eq!(error.code, ErrorCode::UntrustedRoot);
    let named = &output.json["results"][0]["error"]["details"]["certificate"];
    assert_eq!(named["sha256"], digest(&held[0]));
    let signer = named_by_the_error(
        "good-intermediate-explicit-false.exe",
        "path-other-root.der",
        &[],
    );
    assert_eq!(hex(signer.der()), hex(&held[0]));

    // `parse` reports each certificate choice from the bytes it holds.
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let exit = rssig::cli::run_with_writers(
        [
            std::ffi::OsString::from("rssig"),
            "parse".into(),
            "--include".into(),
            "der".into(),
            fixtures
                .join("good-intermediate-explicit-false.exe")
                .into_os_string(),
        ],
        &mut stdout,
        &mut stderr,
    )
    .unwrap();
    assert_eq!(exit, 0, "{}", String::from_utf8_lossy(&stderr));
    let parsed: Value = serde_json::from_slice(&stdout).unwrap();
    let choices = parsed["results"][0]["signatures"][0]["certificate_choices"]
        .as_array()
        .unwrap();
    assert_eq!(choices.len(), 2);
    for (index, choice) in choices.iter().enumerate() {
        assert_eq!(choice["der"], hex(&held[index]));
        let certificate = &choice["certificate"];
        assert_eq!(certificate["sha256"], digest(&held[index]));
        assert_eq!(choice["sha256"], certificate["sha256"]);
    }
}

/// PATH-032: a certificate's signature is verified over the
/// tbsCertificate bytes the file holds, not over their re-encoding.
/// Each fixture writes `critical FALSE` on one extension of its signer, of its
/// intermediate or of both, which DER leaves out (X.690 section 11.5), so the
/// certificate decodes and re-encodes to other bytes. Where its issuer signed
/// the bytes written, the chain verifies; where it signed only the canonical
/// bytes, which the file does not hold, the path fails, as `openssl verify`
/// does (OpenSSL 3.0.13 checked each fixture's two embedded certificates).
#[test]
fn a_certificate_signature_is_verified_over_the_bytes_the_file_holds() {
    use rssig_engine::parse::{Pe, SignedData};
    use x509_cert::{
        Certificate,
        der::{Decode, Encode},
    };
    let fixtures = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    // Which of the signer and the intermediate (in the file's order) each
    // fixture writes with `critical FALSE`, and whether the file verifies.
    let fixtures_and_outcomes = [
        ("good-explicit-false-signer.exe", [true, false], true),
        ("good-explicit-false-intermediate.exe", [false, true], true),
        ("good-intermediate-explicit-false.exe", [true, true], true),
        ("bad-explicit-false-signer.exe", [true, false], false),
        ("bad-explicit-false-intermediate.exe", [false, true], false),
    ];
    for (name, written, verifies) in fixtures_and_outcomes {
        // The premise: a certificate is written out exactly where the
        // fixture says, so it does not re-encode to itself.
        let file = std::fs::read(fixtures.join(name)).unwrap();
        let pe = Pe::parse(&file).unwrap();
        let signed = SignedData::parse(pe.signature().unwrap()).unwrap();
        let choices = signed.certificate_choices();
        assert_eq!(choices.len(), 2, "{name}");
        let canonical = {
            let file = std::fs::read(fixtures.join("good-intermediate.exe")).unwrap();
            let pe = Pe::parse(&file).unwrap();
            let signed = SignedData::parse(pe.signature().unwrap()).unwrap();
            signed
                .certificate_choices()
                .iter()
                .map(|choice| choice.as_der().to_vec())
                .collect::<Vec<_>>()
        };
        for (index, choice) in choices.iter().enumerate() {
            let der = choice.as_der();
            let encoded = Certificate::from_der(der).unwrap().to_der().unwrap();
            assert_eq!(encoded != der, written[index], "{name} certificate {index}");
            if !written[index] {
                // A certificate the fixture leaves alone is the one
                // `good-intermediate.exe` holds, which verifies, so the
                // failure below is the written certificate's.
                assert_eq!(
                    der,
                    canonical[index].as_slice(),
                    "{name} certificate {index}"
                );
            } else {
                // A written certificate has the tbsCertificate of the one in
                // `good-intermediate.exe` (its re-encoding is that
                // certificate). One that fails keeps its issuer's signature
                // over the canonical bytes, so it re-encodes to that
                // certificate; one that verifies carries another signature,
                // made over the bytes written.
                let original = Certificate::from_der(&canonical[index]).unwrap();
                let written_certificate = Certificate::from_der(der).unwrap();
                assert_eq!(
                    written_certificate.tbs_certificate, original.tbs_certificate,
                    "{name} certificate {index}"
                );
                assert_eq!(
                    written_certificate.signature == original.signature,
                    !verifies,
                    "{name} certificate {index}"
                );
            }
        }
        let output = run_fixture(
            name,
            &[
                "verify",
                "--no-system-roots",
                "--roots",
                "fixtures/root.der",
                "--no-revocation",
                "--time",
                "1800000000",
            ],
        );
        if verifies {
            expect_success(&output);
            let chain = output.json["results"][0]["signatures"][0]["path"]
                .as_array()
                .unwrap();
            assert_eq!(chain.len(), 3, "{name}");
        } else {
            let error = output.failure();
            assert_eq!(error.code, ErrorCode::CertificateChainInvalid, "{name}");
            assert_eq!(error.stage, Stage::CertificateChain, "{name}");
            assert_eq!(error.details()["failure"], "invalid_signature", "{name}");
        }
    }
}

/// PATH-032: an embedded certificate the file holds twice, once canonical and
/// once written with `critical FALSE`, with the one signature its issuer made
/// over the bytes written, is one candidate (the copies re-encode alike): the
/// first in the file, as OpenSSL takes the first issuer it finds. Written
/// first, the path verifies and the chain reports that copy; canonical first,
/// the copy tried is the one the issuer's signature does not cover and the
/// path fails, though the written copy follows.
#[test]
fn an_intermediate_held_twice_is_one_candidate_the_first_copy() {
    use rssig_engine::parse::{Pe, SignedData};
    use x509_cert::{
        Certificate,
        der::{Decode, Encode},
    };
    let fixtures = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let held = |name: &str| -> Vec<Vec<u8>> {
        let file = std::fs::read(fixtures.join(name)).unwrap();
        let pe = Pe::parse(&file).unwrap();
        let signed = SignedData::parse(pe.signature().unwrap()).unwrap();
        signed
            .certificate_choices()
            .iter()
            .map(|choice| choice.as_der().to_vec())
            .collect()
    };
    // The written copy, as the file with the intermediate once holds it.
    let written = held("good-explicit-false-intermediate.exe")[1].clone();
    for (name, written_first) in [
        (
            "good-explicit-false-intermediate-twice-written-first.exe",
            true,
        ),
        (
            "bad-explicit-false-intermediate-twice-canonical-first.exe",
            false,
        ),
    ] {
        let copies = held(name);
        assert_eq!(copies.len(), 3, "{name}");
        // The premise: the two copies of the intermediate decode alike, are
        // other bytes, re-encode alike, the written copy is the one the
        // issuer signed, and the other is canonical, in the order the name
        // says.
        let decoded: Vec<_> = copies[1..]
            .iter()
            .map(|der| Certificate::from_der(der).unwrap())
            .collect();
        assert_eq!(decoded[0], decoded[1], "{name}");
        assert_ne!(copies[1], copies[2], "{name}");
        assert_eq!(
            decoded[0].to_der().unwrap(),
            decoded[1].to_der().unwrap(),
            "{name}"
        );
        assert_eq!(
            copies[1..].iter().filter(|c| **c == written).count(),
            1,
            "{name}"
        );
        assert_eq!(copies[1] == written, written_first, "{name}");
        let canonical = &copies[if written_first { 2 } else { 1 }];
        assert_eq!(
            &Certificate::from_der(canonical).unwrap().to_der().unwrap(),
            canonical,
            "{name}"
        );
        let output = run_fixture(
            name,
            &[
                "verify",
                "--no-system-roots",
                "--roots",
                "fixtures/root.der",
                "--no-revocation",
                "--time",
                "1800000000",
            ],
        );
        if written_first {
            expect_success(&output);
            let chain = output.json["results"][0]["signatures"][0]["path"]
                .as_array()
                .unwrap();
            assert_eq!(chain.len(), 3, "{name}");
            assert_eq!(
                chain[1]["sha256"],
                format!("{:x}", Sha256::digest(&written)),
                "{name}"
            );
        } else {
            let error = output.failure();
            assert_eq!(error.code, ErrorCode::CertificateChainInvalid, "{name}");
            assert_eq!(error.stage, Stage::CertificateChain, "{name}");
            assert_eq!(error.details()["failure"], "invalid_signature", "{name}");
        }
    }
}

/// CMS-004, PATH-031: a signer the file holds twice, canonical and written
/// with `critical FALSE`, both carrying the signature its issuer made over the
/// canonical bytes, is one candidate and the report is the smaller encoding
/// (the canonical copy) whichever comes first. That is the copy the issuer
/// signed, so the file verifies: the case pins the report, not a failure.
#[test]
fn a_signer_held_twice_reports_the_smaller_encoding_whichever_comes_first() {
    use rssig_engine::parse::{Pe, SignedData};
    use x509_cert::{
        Certificate,
        der::{Decode, Encode},
    };
    let fixtures = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let held = |name: &str| -> Vec<Vec<u8>> {
        let file = std::fs::read(fixtures.join(name)).unwrap();
        let pe = Pe::parse(&file).unwrap();
        let signed = SignedData::parse(pe.signature().unwrap()).unwrap();
        signed
            .certificate_choices()
            .iter()
            .map(|choice| choice.as_der().to_vec())
            .collect()
    };
    // The signer as `good-intermediate.exe` holds it: canonical, and the
    // smaller encoding.
    let canonical = held("good-intermediate.exe")[0].clone();
    for (name, canonical_first) in [
        ("good-explicit-false-signer-twice.exe", true),
        ("good-explicit-false-signer-twice-reversed.exe", false),
    ] {
        let copies = held(name);
        assert_eq!(copies.len(), 3, "{name}");
        // The premise: the two copies of the signer decode alike, differ in
        // bytes, re-encode alike, the written one is larger, and the order is
        // the one the name says.
        let decoded: Vec<_> = copies[..2]
            .iter()
            .map(|der| Certificate::from_der(der).unwrap())
            .collect();
        assert_eq!(decoded[0], decoded[1], "{name}");
        assert_ne!(copies[0], copies[1], "{name}");
        assert_eq!(
            decoded[0].to_der().unwrap(),
            decoded[1].to_der().unwrap(),
            "{name}"
        );
        assert_eq!(copies[0] == canonical, canonical_first, "{name}");
        assert_eq!(
            copies[..2].iter().filter(|c| **c == canonical).count(),
            1,
            "{name}"
        );
        let written = &copies[usize::from(canonical_first)];
        assert!(canonical < *written, "{name}");
        let output = run_fixture(
            name,
            &[
                "verify",
                "--no-system-roots",
                "--roots",
                "fixtures/root.der",
                "--no-revocation",
                "--time",
                "1800000000",
            ],
        );
        expect_success(&output);
        let signature = &output.json["results"][0]["signatures"][0];
        let digest = format!("{:x}", Sha256::digest(&canonical));
        assert_eq!(signature["signer"]["sha256"], digest, "{name}");
        assert_eq!(signature["path"][0]["sha256"], digest, "{name}");
        // The certificate the library's result holds is the canonical copy.
        let verification = verify_library(name, &["root.der"], &[], 1_800_000_000).unwrap();
        let verified = first_verified(&verification);
        assert_eq!(verified.signer().sha256(), digest, "{name}");
        assert_eq!(verified.signer().der(), canonical, "{name}");
        let path = verified.path().unwrap().certificates();
        assert_eq!(path[0].sha256(), digest, "{name}");
    }
}

#[test]
fn an_extension_defect_names_the_certificate_by_the_bytes_it_was_given_in() {
    // PATH-013, PATH-031 (PATH-T030): the signer is written with `critical
    // FALSE`, which it does not re-encode with, so `certificate_sha256` is the
    // fingerprint of the bytes the file holds, which the error gives a library
    // caller and `details.certificate` names by the same digest.
    let output = run(
        "noncanonical-leaf-malformed-bc.exe",
        "fixtures/path-root.der",
    );
    let details = &output.json["results"][0]["error"]["details"];
    assert_eq!(details["reason"], "malformed_extension");
    assert_eq!(details["extension"], "2.5.29.19");
    let crls = ["path-root.crl", "path-issuer.crl"];
    let signer = named_by_the_error("noncanonical-leaf-malformed-bc.exe", "path-root.der", &crls);
    assert_eq!(
        details["certificate_sha256"],
        format!("{:x}", Sha256::digest(signer.der())).as_str()
    );
    assert_eq!(
        details["certificate_sha256"],
        details["certificate"]["sha256"]
    );
}

/// PATH-032, PATH-T049: byte-identical copies of one embedded certificate are
/// one candidate, so they do not spend the path-build call limit. The file
/// holds twelve decoy issuers, two copies of each, before the real
/// intermediate: were every copy a candidate the search would
/// stop at the limit (LIMIT-001) before the intermediate, as it does with
/// the dedupe of `builder_candidates` removed; as it is, it reaches it and
/// the chain verifies, through the intermediate `good-intermediate.exe` holds.
#[test]
fn repeated_copies_of_a_decoy_issuer_do_not_spend_the_path_build_limit() {
    use rssig_engine::parse::{Pe, SignedData};
    let fixtures = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let held = |name: &str| -> Vec<Vec<u8>> {
        let file = std::fs::read(fixtures.join(name)).unwrap();
        let pe = Pe::parse(&file).unwrap();
        let signed = SignedData::parse(pe.signature().unwrap()).unwrap();
        signed
            .certificate_choices()
            .iter()
            .map(|choice| choice.as_der().to_vec())
            .collect()
    };
    let name = "good-intermediate-behind-repeated-decoys.exe";
    let plain = held("good-intermediate.exe");
    let copies = held(name);
    // The premise: the signer, then twenty-four decoy certificates that are
    // twelve distinct ones twice each, then the real intermediate, last.
    assert_eq!(copies.len(), 1 + 24 + 1);
    assert_eq!(copies[0], plain[0]);
    assert_eq!(copies[25], plain[1]);
    let decoys = &copies[1..25];
    assert_eq!(decoys[..12], decoys[12..]);
    let distinct: std::collections::BTreeSet<_> = decoys.iter().collect();
    assert_eq!(distinct.len(), 12);
    let output = run_fixture(
        name,
        &[
            "verify",
            "--no-system-roots",
            "--roots",
            "fixtures/root.der",
            "--no-revocation",
            "--time",
            "1800000000",
        ],
    );
    expect_success(&output);
    let chain = output.json["results"][0]["signatures"][0]["path"]
        .as_array()
        .unwrap();
    assert_eq!(chain.len(), 3);
    assert_eq!(
        chain[1]["sha256"],
        format!("{:x}", Sha256::digest(&plain[1]))
    );
}

/// LIMIT-001: a search that makes 212,023 path-build calls, more than the
/// 200,000 of webpki, reaches the intermediate `good-intermediate.exe` holds,
/// the last of the file's candidates; one that would make more than 262,144 stops
/// there and fails the file for its limit. The files differ in one decoy issuer
/// alone.
#[test]
fn a_search_tries_262144_issuers_and_no_more() {
    let verify = |name| {
        run_fixture(
            name,
            &[
                "verify",
                "--no-system-roots",
                "--roots",
                "fixtures/root.der",
                "--no-revocation",
                "--time",
                "1800000000",
            ],
        )
    };
    let path = |name| {
        let output = verify(name);
        expect_success(&output);
        output.json["results"][0]["signatures"][0]["path"].clone()
    };
    assert_eq!(
        path("good-intermediate-behind-crossing-decoys.exe"),
        path("good-intermediate.exe")
    );
    let output = verify("bad-intermediate-behind-more-crossing-decoys.exe");
    let error = &output.json["results"][0]["error"];
    assert_eq!(output.exit_code, 1);
    assert_eq!(error["code"], "certificate_chain_invalid");
    assert_eq!(error["stage"], "certificate_chain");
    assert_eq!(error["details"]["failure"], "path_build_limit");
}

/// PATH-034: a name written as a UniversalString is reported under its own
/// tag, in every place a report holds a name: `rdns` as `universal_string`
/// with its text and octets, and `display` as `<oid>=#<DER>` with the tag the
/// file has (0x1c), not the tag the engine reads it under; the bytes the report
/// holds are the file's.
#[test]
fn a_universal_string_name_is_reported_under_its_own_tag() {
    let arguments = [
        "verify",
        "--no-system-roots",
        "--roots",
        "fixtures/universal-names-root.der",
        "--crl",
        "fixtures/good.crl",
        "--crl",
        "fixtures/good-intermediate.crl",
        "--time",
        "1800000000",
    ];
    let output = run_fixture("good-universal-names.exe", &arguments);
    expect_success(&output);
    // The names are read of the certificates the library's result holds,
    // which the answer's path names.
    let verification = verify_library_as("good-universal-names.exe", &arguments).unwrap();
    let held = certificate_reports(&verification);
    let chain = held["chain"].as_array().unwrap();
    assert_eq!(chain.len(), 3);
    let path = &output.json["results"][0]["signatures"][0]["path"];
    for (named, held) in path.as_array().unwrap().iter().zip(chain) {
        assert_eq!(named["sha256"], held["sha256"]);
    }
    assert_eq!(path.as_array().unwrap().len(), 3);
    let ucs4 = |text: &str| -> String {
        text.chars()
            .map(|c| format!("{:08x}", u32::from(c)))
            .collect()
    };
    for (certificate, field, text) in [
        (0, "issuer", "rssig intermediate"),
        (1, "subject", "rssig intermediate"),
        (1, "issuer", "rssig test root"),
        (2, "subject", "rssig test root"),
    ] {
        let name = &chain[certificate][field];
        assert_eq!(
            name["display"],
            format!("2.5.4.3=#1c{:02x}{}", 4 * text.len(), ucs4(text)),
            "{field} of certificate {certificate}"
        );
        let attribute = &name["rdns"][0][0];
        assert_eq!(attribute["asn1_tag"], "universal_string");
        assert_eq!(attribute["value"], text);
        assert_eq!(attribute["raw_value_hex"], ucs4(text));
    }
    // The bytes of each certificate are the file's: x509-cert alone would
    // write the placeholder tag where the file has 0x1c.
    for certificate in chain {
        let hex = certificate["der_hex"].as_str().unwrap();
        assert!(!hex.contains("dc4800") && !hex.contains("dc3c00"), "{hex}");
    }
}

/// PATH-037: the signer's issuer, or the intermediate's, spelled otherwise
/// than the subject above it in ways OpenSSL's name comparison makes equal
/// (case, white space, PrintableString for UTF8String, a SET OF out of DER
/// order: PATH-T048) is found, and the path verifies through the file's own
/// intermediate to the configured root; the report keeps each name as the
/// file writes it. With the CRLs, which spell the issuers as the
/// certificates above write them, revocation is checked (CRL-041).
#[test]
fn an_issuer_spelled_otherwise_is_found_by_openssls_name_comparison() {
    use rssig_engine::parse::{Pe, SignedData};
    let hex = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
    let fixtures = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    // The certificates as the file holds them: the signer, the intermediate.
    let embedded = |name: &str| -> Vec<Vec<u8>> {
        let file = std::fs::read(fixtures.join(name)).unwrap();
        let pe = Pe::parse(&file).unwrap();
        let signed = SignedData::parse(pe.signature().unwrap()).unwrap();
        signed
            .certificate_choices()
            .iter()
            .map(|choice| choice.as_der().to_vec())
            .collect()
    };
    let root = std::fs::read(fixtures.join("root.der")).unwrap();
    for (name, revocation) in [
        ("good-issuer-name-case.exe", true),
        ("good-root-name-case.exe", true),
        ("good-issuer-name-spaces.exe", false),
        ("good-issuer-name-printable.exe", false),
        ("good-issuer-name-set-order.exe", false),
    ] {
        let mut arguments = vec![
            "verify",
            "--no-system-roots",
            "--roots",
            "fixtures/root.der",
        ];
        if revocation {
            arguments.extend([
                "--crl",
                "fixtures/good.crl",
                "--crl",
                "fixtures/good-intermediate.crl",
            ]);
        } else {
            arguments.push("--no-revocation");
        }
        arguments.extend(["--time", "1800000000"]);
        let output = run_fixture(name, &arguments);
        expect_success(&output);
        let policy = &output.json["results"][0]["policy"];
        assert_eq!(policy["trust"], "roots", "{name}");
        let checked = if revocation { "crl" } else { "none" };
        assert_eq!(policy["revocation"], checked, "{name}");
        let named = &output.json["results"][0]["signatures"][0]["path"];
        assert_eq!(named.as_array().unwrap().len(), 3, "{name}");
        let held = certificate_reports(&verify_library_as(name, &arguments).unwrap());
        let chain = held["chain"].as_array().unwrap();
        assert_eq!(chain.len(), 3, "{name}");
        for (named, held) in named.as_array().unwrap().iter().zip(chain) {
            assert_eq!(named["sha256"], held["sha256"], "{name}");
        }
        let mut certificates = embedded(name);
        assert_eq!(certificates.len(), 2, "{name}");
        certificates.push(root.clone());
        for (at, certificate) in certificates.iter().enumerate() {
            assert_eq!(
                chain[at]["der_hex"],
                hex(certificate),
                "{name}: certificate {at} is reported as the file holds it"
            );
        }
    }
}

/// PATH-037: a name that differs in its text, or only in the case of a
/// non-ASCII letter (OpenSSL folds ASCII case only), finds no issuer.
#[test]
fn an_issuer_name_openssl_does_not_compare_equal_is_not_found() {
    for name in [
        "bad-issuer-name-other-text.exe",
        "bad-issuer-name-unicode-case.exe",
    ] {
        let output = run_fixture(
            name,
            &[
                "verify",
                "--no-system-roots",
                "--roots",
                "fixtures/root.der",
                "--no-revocation",
                "--time",
                "1800000000",
            ],
        );
        assert_eq!(output.exit_code, 1, "{name}: {}", output.json);
        let error = &output.json["results"][0]["error"];
        assert_eq!(error["code"], "untrusted_root", "{name}: {error}");
        assert_eq!(error["stage"], "certificate_chain", "{name}: {error}");
    }
}

/// PATH-040 (PATH-T057): a name holding a BMPString with a lone surrogate unit
/// or of odd length, or a UTF8String that is not UTF-8, refuses its
/// certificate, as OpenSSL refuses to read it: in each chain the two names
/// that hold it are byte for byte the same, so only the refusal rejects the
/// file, whether trusted, integrity-only or parsed. A TSA certificate held only
/// in a timestamp token's own set refuses the token when verified
/// (`invalid_timestamp`) and the file when parsed. A CRL of each
/// kind or a root whose names hold one is refused as an input, and a TSTInfo
/// `tsa` directoryName holding one refuses the token. A VisibleString in the
/// issuer or subject of a certificate, or the issuer of a CRL, refuses it too
/// (PATH-051).
#[test]
fn a_name_that_is_no_unicode_text_refuses_what_holds_it() {
    let trusted: &[&str] = &[
        "verify",
        "--no-system-roots",
        "--roots",
        "fixtures/root.der",
        "--no-revocation",
        "--time",
        "1800000000",
    ];
    let integrity: &[&str] = &["verify", "--integrity-only", "--time", "1800000000"];
    let parse: &[&str] = &["parse"];
    let token: &[&str] = &[
        "verify",
        "--no-system-roots",
        "--roots",
        "fixtures/root.der",
        "--crl",
        "fixtures/good.crl",
        "--time",
        "1800000000",
    ];
    for (input, arguments) in [
        ("bad-name-bmp-surrogate.exe", trusted),
        ("bad-name-bmp-surrogate.exe", integrity),
        ("bad-name-bmp-surrogate.exe", parse),
        ("bad-name-bmp-odd-length.exe", trusted),
        ("bad-name-utf8-not-utf8.exe", trusted),
        ("bad-name-visible-string.exe", trusted),
        ("bad-name-visible-string.exe", integrity),
        // `parse` reads every timestamp token's certificates as it parses.
        ("bad-name-tsa-certificate-utf8-not-utf8.exe", parse),
    ] {
        let output = run_fixture(input, arguments);
        assert_eq!(output.exit_code, 1, "{input}");
        let error = &output.json["results"][0]["error"];
        assert_eq!(error["code"], "malformed_cms", "{input}");
        assert_eq!(error["stage"], "cms", "{input}");
        let detail = error["detail"].as_str().unwrap();
        assert!(
            detail.starts_with("invalid embedded certificate:"),
            "{input}: {detail}"
        );
    }
    // A TSA certificate held only in a timestamp token's own set refuses the
    // token when it is verified, trusted or integrity-only.
    for arguments in [token, integrity] {
        let output = run_fixture("bad-name-tsa-certificate-utf8-not-utf8.exe", arguments);
        assert_eq!(output.exit_code, 1, "{arguments:?}");
        let error = &output.json["results"][0]["error"];
        assert_eq!(error["code"], "invalid_timestamp", "{arguments:?}");
        assert_eq!(error["stage"], "timestamp", "{arguments:?}");
        let detail = error["detail"].as_str().unwrap();
        assert!(
            detail.starts_with("invalid embedded certificate: invalid utf-8 sequence"),
            "{detail}"
        );
    }
    let path = |name: &str| {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
        path.join(name).to_str().unwrap().to_string()
    };
    let (root, good_crl, bad_root) = (
        path("root.der"),
        path("good.crl"),
        path("root-name-utf8-not-utf8.der"),
    );
    for crl in [
        "crl-name-bmp-surrogate.crl",
        "crl-name-bmp-odd-length.crl",
        "crl-name-utf8-not-utf8.crl",
        "crl-root-issuer-visible.crl",
    ] {
        expect_command_error(
            "good-intermediate.exe",
            &[
                "verify",
                "--no-system-roots",
                "--roots",
                &root,
                "--crl",
                &good_crl,
                "--crl",
                &path(crl),
                "--time",
                "1800000000",
            ],
            crl,
        );
    }
    for root in [&bad_root, &path("root-name-visible-string.der")] {
        expect_command_error(
            "good-pe64.exe",
            &[
                "verify",
                "--no-system-roots",
                "--roots",
                root,
                "--no-revocation",
                "--time",
                "1800000000",
            ],
            root,
        );
    }
    let output = run_fixture(
        "tsa-name-utf8-not-utf8.exe",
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
    assert_eq!(output.exit_code, 1);
    let error = &output.json["results"][0]["error"];
    assert_eq!(error["code"], "invalid_timestamp");
    assert_eq!(error["stage"], "timestamp");
    assert!(error["details"].get("reason").is_none(), "{error}");
}

/// PATH-T062: the other Authenticode formats take PATH-007's rule too. Each
/// accepts a signer without an extKeyUsage on a path free of EKUs, and
/// rejects it under an issuer that carries one.
fn signer_without_eku_follows_the_authenticode_rule(format: &str, extension: &str) {
    let good = format!("{format}-good-path-leaf-no-eku.{extension}");
    selected(
        &good,
        "fixtures/path-root.der",
        &["leaf-no-eku", "issuer", "root"],
    );
    let bad = format!("{format}-bad-path-leaf-no-eku-ca-eku.{extension}");
    rejected(
        &bad,
        "fixtures/path-root.der",
        ErrorCode::InvalidEku,
        Stage::Certificate,
        "lacks required EKU",
    );
    chain_carries_eku(&run(&bad, "fixtures/path-root.der"), "path-ca-good-eku.der");
}

#[test]
fn cab_signer_without_eku_follows_the_authenticode_rule() {
    signer_without_eku_follows_the_authenticode_rule("cab", "cab");
}

#[test]
fn msp_signer_without_eku_follows_the_authenticode_rule() {
    signer_without_eku_follows_the_authenticode_rule("msp", "msp");
}

#[test]
fn navx_signer_without_eku_follows_the_authenticode_rule() {
    signer_without_eku_follows_the_authenticode_rule("navx", "navx");
}

#[test]
fn powershell_signer_without_eku_follows_the_authenticode_rule() {
    signer_without_eku_follows_the_authenticode_rule("powershell", "ps1");
}

#[test]
fn powershell_xml_signer_without_eku_follows_the_authenticode_rule() {
    signer_without_eku_follows_the_authenticode_rule("psxml", "ps1xml");
}

#[test]
fn wsh_signer_without_eku_follows_the_authenticode_rule() {
    signer_without_eku_follows_the_authenticode_rule("wsh", "vbs");
}

/// PATH-007: every `invalid_eku` at `certificate` names the signer in
/// `details.certificate` and the usage in `details.required_eku`, as the
/// path-stage errors do: an Authenticode signer that lists another usage, an
/// MSIX/AppX signer without an extKeyUsage, an RDP signer that lists none of
/// RDP's usages or has no extKeyUsage (for which `required_eku` is code
/// signing, the first usage RDP tries), and an Authenticode signer without
/// one whose chain carries one, which adds `reason` and `certificate_sha256`.
#[test]
fn every_signer_stage_invalid_eku_names_the_signer_and_the_required_usage() {
    let trusted = |input: &str, roots: &str, crls: &[&str]| {
        let mut args = vec![
            "verify",
            "--no-system-roots",
            "--roots",
            roots,
            "--time",
            "1800000000",
        ];
        for &crl in crls {
            args.extend(["--crl", crl]);
        }
        let output = run_fixture(input, &args);
        assert_eq!(output.exit_code, 1, "{input}: {}", output.json);
        let error = output.json["results"][0]["error"].clone();
        assert_eq!(error["code"], "invalid_eku", "{input}");
        assert_eq!(error["stage"], "certificate", "{input}");
        error["details"].clone()
    };
    let signer = |input: &str| {
        let output = run_fixture(
            input,
            &["verify", "--integrity-only", "--time", "1800000000"],
        );
        assert_eq!(output.exit_code, 0, "{input}: {}", output.json);
        let integrity = verify_library_integrity(input, 1_800_000_000).unwrap();
        let report = certificate_report(first_verified(&integrity).signer());
        let named = serde_json::json!({
            "sha256": report["sha256"], "subject": report["subject"]["display"],
        });
        assert_eq!(output.json["results"][0]["signatures"][0]["signer"], named);
        named
    };
    for input in [
        "bad-signer-eku.exe",
        "msi-bad-signer-eku.msi",
        "bad-appx-signer-no-eku.msix",
        "bad-rdp-eku.rdp",
        "bad-rdp-no-eku.rdp",
    ] {
        assert_eq!(
            trusted(input, "fixtures/root.der", &["fixtures/good.crl"]),
            serde_json::json!({
                "certificate": signer(input),
                "required_eku": "1.3.6.1.5.5.7.3.3",
            }),
            "{input}"
        );
    }
    let details = trusted(
        "bad-path-leaf-no-eku-ca-eku.exe",
        "fixtures/path-root.der",
        &["fixtures/path-root.crl", "fixtures/path-issuer.crl"],
    );
    assert_eq!(details["reason"], "chain_carries_eku");
    assert_eq!(
        details["certificate"],
        signer("bad-path-leaf-no-eku-ca-eku.exe")
    );
    assert_eq!(details["required_eku"], "1.3.6.1.5.5.7.3.3");
}

/// PATH-041 (LIMIT-T056): a certificate whose issuer is over 1,048,576
/// octets, or whose tbsCertificate has over 16,384 fields, is refused as a
/// limit wherever a file holds it, used or not, and fails the file under both
/// policies: in a signature's set, in its timestamp token's, and in a nested
/// signature's, which `any` would set aside were it malformed. One of
/// 1,048,576 octets verifies.
#[test]
fn a_certificate_over_a_limit_is_refused_wherever_a_file_holds_it() {
    let trusted = [
        "verify",
        "--no-system-roots",
        "--roots",
        "fixtures/root.der",
        "--crl",
        "fixtures/good.crl",
        "--time",
        "1800000000",
        "--signatures",
    ];
    let with = |policy| [&trusted[..], &[policy]].concat();
    let name = serde_json::json!({
        "resource": "certificate_name_bytes", "limit": 1048576, "used": 0, "requested": 1048577
    });
    let fields = serde_json::json!({
        "resource": "certificate_fields", "limit": 16384, "used": 16384, "requested": 1
    });
    for policy in ["all", "any"] {
        let output = run_fixture("limit-certificate-name-1048576.msix", &with(policy));
        assert_eq!(output.exit_code, 0, "{policy}");
        let verification =
            verify_library_as("limit-certificate-name-1048576.msix", &with(policy)).unwrap();
        assert_eq!(first_verified(&verification).certificates().len(), 2);
        for (input, details) in [
            ("limit-certificate-name-1048577.msix", &name),
            ("limit-certificate-name-in-token.msix", &name),
            ("limit-certificate-name-nested.msix", &name),
            ("limit-certificate-name-no-text-nested.msix", &name),
            ("limit-certificate-fields.msix", &fields),
        ] {
            let output = run_fixture(input, &with(policy));
            assert_eq!(output.exit_code, 1, "{input}, {policy}");
            let error = output.failure();
            assert_eq!(error.code, ErrorCode::ResourceLimitExceeded, "{input}");
            assert_eq!(error.stage, Stage::Cms, "{input}");
            assert_eq!(&serde_json::json!(error.details()), details, "{input}");
        }
    }
}

/// PATH-041: `parse` refuses such a certificate as verification does. It reads
/// no MSIX, whose signature is compressed, so the CMS is made here, from the
/// signature of a committed PE: `parse` checks no signature.
#[test]
fn parse_refuses_a_certificate_over_a_limit() {
    fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        if body.len() < 128 {
            out.push(body.len() as u8);
        } else {
            let length = (body.len() as u32).to_be_bytes();
            out.push(0x84);
            out.extend(length);
            // Minimal: without the leading zeros.
            let zeros = length.iter().take_while(|octet| **octet == 0).count();
            out.drain(2..2 + zeros);
            out[1] -= zeros as u8;
        }
        out.extend_from_slice(body);
        out
    }
    /// The header's length and the whole length of the first element.
    fn lengths(der: &[u8]) -> (usize, usize) {
        match der[1] {
            short @ 0..128 => (2, 2 + usize::from(short)),
            long => {
                let header = 2 + usize::from(long & 0x7f);
                let body = der[2..header]
                    .iter()
                    .fold(0, |length, octet| length << 8 | usize::from(*octet));
                (header, header + body)
            }
        }
    }
    /// `der` with the element at `path`, a child's index at each level,
    /// replaced.
    fn replaced(der: &[u8], path: &[usize], by: &[u8]) -> Vec<u8> {
        let Some((at, below)) = path.split_first() else {
            return by.to_vec();
        };
        let (mut rest, mut body) = (&der[lengths(der).0..], Vec::new());
        for index in 0.. {
            if rest.is_empty() {
                break;
            }
            let (child, after) = rest.split_at(lengths(rest).1);
            if index == *at {
                body.extend(replaced(child, below, by));
            } else {
                body.extend(child);
            }
            rest = after;
        }
        tlv(der[0], &body)
    }
    let name = |octets: usize| {
        // Four headers of five octets and the five of 2.5.4.12, a title.
        let value = tlv(0x0c, &vec![b'a'; octets - 25]);
        let attribute = tlv(0x30, &[&[6, 3, 0x55, 4, 12][..], &value].concat());
        let name = tlv(0x30, &tlv(0x31, &attribute));
        assert_eq!(name.len(), octets);
        name
    };
    let pe = std::fs::read(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/good-pe64.exe"),
    )
    .unwrap();
    let parsed = rssig_engine::parse::Pe::parse(&pe).unwrap();
    let (scratch, signed) = (
        Scratch::new("certificate-limit"),
        parsed.signature().unwrap(),
    );
    // At the cap the certificate is read and reported.
    for (octets, details) in [
        (1 << 20, None),
        (
            (1 << 20) + 1,
            Some(serde_json::json!({
                "resource": "certificate_name_bytes", "limit": 1048576, "used": 0, "requested": 1048577
            })),
        ),
    ] {
        // ContentInfo, [0], SignedData, certificates, the first one's
        // tbsCertificate, and its issuer after version, serial and algorithm.
        let cms = replaced(signed, &[1, 0, 3, 0, 0, 3], &name(octets));
        let file = scratch.0.join(format!("{octets}.p7b"));
        std::fs::write(&file, cms).unwrap();
        let arguments = ["rssig", "parse", "--format", "cms", file.to_str().unwrap()];
        let mut stdout = Vec::new();
        let exit = rssig::cli::run(arguments, &mut stdout).unwrap();
        let json: Value = serde_json::from_slice(&stdout).unwrap();
        let result = &json["results"][0];
        let Some(details) = details else {
            assert_eq!(exit, 0, "{octets}");
            let choice = &result["signatures"][0]["certificate_choices"][0];
            let issuer = &choice["certificate"]["issuer"]["rdns"][0][0]["value"];
            assert_eq!(issuer.as_str().unwrap().len(), octets - 25);
            continue;
        };
        assert_eq!(exit, 1, "{octets}");
        let error = &result["error"];
        assert_eq!(error["code"], "resource_limit_exceeded", "{octets}");
        assert_eq!(error["stage"], "cms", "{octets}");
        assert_eq!(error["details"], details, "{octets}");
    }
}

/// PATH-013, PATH-011 (PATH-T016): a path that ends at a configured root with
/// an extension that does not decode fails, alone and beside a clean copy of
/// the root in either order, and names that root. A nameConstraints the path
/// builder reads and cannot fails the search itself when no copy serves.
#[test]
fn bad_path_configured_root_whose_extension_does_not_decode() {
    for (label, extension) in [
        ("bc", "2.5.29.19"),
        ("ku", "2.5.29.15"),
        ("eku", "2.5.29.37"),
        ("eku-padded-purpose", "2.5.29.37"),
        ("san", "2.5.29.17"),
        ("nc", "2.5.29.30"),
        ("nc-other-name", "2.5.29.30"),
        ("crldp", "2.5.29.31"),
        ("ski", "2.5.29.14"),
        ("aki", "2.5.29.35"),
    ] {
        let (clean, damaged) = (
            "fixtures/path-root.der",
            format!("fixtures/path-root-undecodable-{label}.der"),
        );
        for roots in [
            vec![&*damaged],
            vec![clean, &damaged],
            vec![&damaged, clean],
        ] {
            let mut args = vec!["verify", "--no-system-roots", "--no-revocation"];
            for root in &roots {
                args.extend(["--roots", root]);
            }
            args.extend(["--time", "1800000000"]);
            let output = run_fixture("good-path-basic.exe", &args);
            let error = output.failure();
            assert_eq!(error.code, ErrorCode::CertificateChainInvalid, "{roots:?}");
            assert_eq!(error.stage, Stage::CertificateChain, "{roots:?}");
            if label == "nc" && roots.len() == 1 {
                assert_eq!(error.details()["failure"], "bad_der");
                continue;
            }
            assert_eq!(
                error.details()["reason"],
                "malformed_extension",
                "{roots:?}"
            );
            assert_eq!(error.details()["extension"], extension, "{roots:?}");
            assert_eq!(
                error.message,
                format!("configured root extension {extension} does not decode")
            );
            assert_eq!(error.details()["required_eku"], "1.3.6.1.5.5.7.3.3");
            assert!(error.details()["certificate"].is_object(), "{roots:?}");
        }
    }
}
