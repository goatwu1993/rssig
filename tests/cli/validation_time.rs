//! TIME-T001 lifetime-signing and certificate/validation-time boundary cases.

use super::support::*;
use rssig_engine::domain::{RevocationStatus, TimeSource, WarnedPath, Warning};
use rssig_engine::{CertificatePath, Verification, VerifiedSignature};
use serde_json::{Value, json};

const T: u64 = 1_800_000_000;
/// [`T`] as a certificate's date, which may be before 1970.
const DATE: i64 = 1_800_000_000;

/// What the library returns for the file and CRLs [`run_file_at`] gives the
/// command, at the same time: the objects of an accepted file, for what the
/// command's JSON names and does not print.
fn library_file_at(file: &str, time: u64, crls: &[&str]) -> Verification {
    verify_library(&format!("time-{file}"), &["root.der"], crls, time).unwrap()
}

fn library_file(file: &str, crls: &[&str]) -> Verification {
    library_file_at(file, T, crls)
}

/// The library's result of what [`run`] runs.
fn library(label: &str, time: u64, revocation: bool) -> Verification {
    let crls: &[&str] = if revocation { &["good.crl"] } else { &[] };
    library_file_at(&format!("{label}.exe"), time, crls)
}

/// The first signature of an accepted file, which verified.
fn first(verification: &Verification) -> &VerifiedSignature {
    verification.signatures()[0].result().unwrap()
}

/// The path of the first signature's signer.
fn signer_path(verification: &Verification) -> &CertificatePath {
    first(verification).path().unwrap()
}

/// The path of the first signature's timestamp.
fn tsa_path(verification: &Verification) -> &CertificatePath {
    first(verification).timestamp().unwrap().path().unwrap()
}

/// How the result says revocation was checked: `crl` or `none`.
fn policy_revocation(output: &Output) -> &Value {
    &output.json["results"][0]["policy"]["revocation"]
}

/// Run a `time-` fixture file at the pinned time with these CRL fixtures;
/// no CRLs selects `--no-revocation`.
fn run_file(file: &str, crls: &[&str]) -> Output {
    run_file_at(file, T, crls)
}

fn run_file_at(file: &str, time: u64, crls: &[&str]) -> Output {
    let mut args: Vec<String> = [
        "verify",
        "--no-system-roots",
        "--roots",
        "fixtures/root.der",
    ]
    .map(String::from)
    .into();
    if crls.is_empty() {
        args.push("--no-revocation".into());
    }
    for crl in crls {
        args.extend(["--crl".into(), format!("fixtures/{crl}")]);
    }
    args.extend(["--time".into(), time.to_string()]);
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    run_fixture(&format!("time-{file}"), &args)
}

fn run(label: &str, time: u64, revocation: bool) -> Output {
    let crls: &[&str] = if revocation { &["good.crl"] } else { &[] };
    run_file_at(&format!("{label}.exe"), time, crls)
}

fn signature(output: &Output) -> &Value {
    expect_success(output);
    &output.json["results"][0]["signatures"][0]
}

fn details(output: &Output) -> &Value {
    &output.json["results"][0]["error"]["details"]
}

fn expired(output: &Output, fragment: Option<&str>) {
    expect_failure(
        output,
        1,
        "certificate_expired",
        "Certificate expired",
        Some("certificate_chain"),
        fragment,
    );
}

fn not_yet_valid(output: &Output, fragment: Option<&str>) {
    expect_failure(
        output,
        1,
        "certificate_not_yet_valid",
        "Certificate not yet valid",
        Some("certificate_chain"),
        fragment,
    );
}

#[test]
fn time_expired_timestamped_signer_is_validated_at_timestamp() {
    let output = run("expired-timestamped", T, true);
    let signature = signature(&output);
    assert_eq!(signature["timestamp"]["signing_time"], T - 5000);
    assert_eq!(
        signature["time"],
        json!({"at": T - 5000, "from": "timestamp"})
    );
    assert_eq!(policy_revocation(&output), "crl");
    let verification = library("expired-timestamped", T, true);
    let path = signer_path(&verification);
    assert_eq!(path.validation_time(), T - 5000);
    assert_eq!(path.time_from(), TimeSource::Timestamp);
    assert!(!path.lifetime_signing());
    assert_eq!(path.revocation().status, RevocationStatus::Good);
    let tsa = tsa_path(&verification);
    assert_eq!(tsa.validation_time(), T - 5000);
    assert_eq!(tsa.time_from(), TimeSource::Timestamp);
    assert!(!tsa.lifetime_signing());
    let time = output.success().signatures[0].time.unwrap();
    assert_eq!(time.at, T - 5000);
}

#[test]
fn time_timestamp_equal_to_validation_time_is_not_future() {
    let output = run("expired-timestamped", T - 5000, false);
    let signature = signature(&output);
    assert_eq!(signature["timestamp"]["signing_time"], T - 5000);
    assert_eq!(signature["time"]["at"], T - 5000);
}

#[test]
fn time_timestamp_one_second_after_validation_time_is_future() {
    let output = run("expired-timestamped", T - 5001, false);
    expect_failure(
        &output,
        1,
        "timestamp_in_future",
        "Timestamp is in the future",
        Some("timestamp"),
        Some("timestamp is in the future"),
    );
    assert_eq!(details(&output)["signing_time"], T - 5000);
    assert_eq!(details(&output)["validation_time"], T - 5001);
}

#[test]
fn time_lifetime_signing_expired_signer_rejects_valid_rfc3161_timestamp() {
    let output = run("lifetime-expired", T, true);
    expired(&output, None);
    let details = details(&output);
    assert_eq!(details["lifetime_signing"], true);
    assert_eq!(details["signing_time"], T - 5000);
    assert_eq!(details["validation_time"], T);
    assert_eq!(details["not_after"], T - 1000);
    assert_eq!(details["required_eku"], "1.3.6.1.5.5.7.3.3");
}

#[test]
fn time_lifetime_signing_expired_signer_rejects_valid_countersignature() {
    let output = run("lifetime-counter-expired", T, true);
    expired(&output, None);
    let details = details(&output);
    assert_eq!(details["lifetime_signing"], true);
    assert_eq!(details["signing_time"], T - 5000);
    assert_eq!(details["validation_time"], T);
    assert_eq!(details["not_after"], T - 1000);
}

#[test]
fn time_lifetime_signing_valid_signer_is_validated_at_validation_time() {
    let output = run("lifetime-valid", T, true);
    let signature = signature(&output);
    assert_eq!(signature["timestamp"]["signing_time"], T - 5000);
    assert_eq!(
        signature["time"],
        json!({"at": T, "from": "validation_time"})
    );
    assert_eq!(policy_revocation(&output), "crl");
    let verification = library("lifetime-valid", T, true);
    let path = signer_path(&verification);
    assert_eq!(path.validation_time(), T);
    assert_eq!(path.time_from(), TimeSource::ValidationTime);
    assert!(path.lifetime_signing());
    assert_eq!(path.revocation().status, RevocationStatus::Good);
    // The TSA chain still uses the timestamp time and is not lifetime signed.
    let tsa = tsa_path(&verification);
    assert_eq!(tsa.validation_time(), T - 5000);
    assert!(!tsa.lifetime_signing());
    let time = output.success().signatures[0].time.unwrap();
    assert_eq!(time.at, T);
}

#[test]
fn time_lifetime_signing_expires_one_second_after_not_after() {
    let output = run("lifetime-valid", T + 1, false);
    expired(&output, None);
    let details = details(&output);
    assert_eq!(details["lifetime_signing"], true);
    assert_eq!(details["signing_time"], T - 5000);
    assert_eq!(details["validation_time"], T + 1);
    assert_eq!(details["not_after"], T);
}

#[test]
fn time_lifetime_signing_requires_validity_at_signing_time() {
    let output = run("lifetime-before-not-before", T, true);
    not_yet_valid(
        &output,
        Some("lifetime-signing certificate was not valid at the signing time"),
    );
    let details = details(&output);
    assert_eq!(details["lifetime_signing"], true);
    assert_eq!(details["signing_time"], T - 5000);
    assert_eq!(details["validation_time"], T);
    assert_eq!(details["not_before"], T - 4000);
    assert_eq!(details["required_eku"], "1.3.6.1.5.5.7.3.3");
    assert_eq!(
        details["certificate"]["subject"],
        "CN=SEC-09 lifetime-before-not-before"
    );
}

#[test]
fn time_timestamp_before_signer_not_before_is_rejected() {
    let output = run("timestamp-before-not-before", T, true);
    not_yet_valid(&output, Some("a certificate in the path is not yet valid"));
    let details = details(&output);
    assert_eq!(details["validation_time"], T - 5000);
    assert_eq!(details["not_before"], T - 4000);
    assert!(details.get("lifetime_signing").is_none());
}

#[test]
fn time_lifetime_signing_without_timestamp_is_reported() {
    let output = run("lifetime-untimestamped", T, true);
    let signature = signature(&output);
    assert!(signature.get("timestamp").is_none());
    assert_eq!(
        signature["time"],
        json!({"at": T, "from": "validation_time"})
    );
    let verification = library("lifetime-untimestamped", T, true);
    assert!(first(&verification).timestamp().is_none());
    assert!(signer_path(&verification).lifetime_signing());
}

/// TIME-004 on a PKCS#9 countersignature: its signingTime is T - 5000, so it
/// is future one second earlier.
#[test]
fn time_countersignature_after_the_validation_time_is_future() {
    let file = "counter-expired-timestamped.exe";
    let output = run_file_at(file, T - 5001, &[]);
    expect_failure(
        &output,
        1,
        "timestamp_in_future",
        "Timestamp is in the future",
        Some("timestamp"),
        None,
    );
    let details = details(&output);
    assert_eq!(details["signing_time"], T - 5000);
    assert_eq!(details["validation_time"], T - 5001);
    assert!(details.get("fractional_seconds").is_none());

    let output = run_file_at(file, T - 5000, &[]);
    let timestamp = &signature(&output)["timestamp"];
    assert_eq!(timestamp["kind"], "pkcs9_countersignature");
    assert_eq!(timestamp["signing_time"], T - 5000);
}

/// TSA-005: a PKCS#9 signingTime has no fraction (RFC 5652 section 11.3), so
/// one half a second after T - 5000 is no timestamp: not in the second before,
/// where a time in an allowed form is future (TIME-004), as the form is judged
/// first, nor in its own second, where a token's genTime is future, nor in the
/// next.
#[test]
fn time_countersignature_with_a_fraction_is_invalid() {
    for now in [T - 5001, T - 5000, T - 4999] {
        let output = run_file_at("counter-timestamp-fraction.exe", now, &[]);
        expect_failure(
            &output,
            1,
            "invalid_timestamp",
            "Invalid timestamp",
            Some("timestamp"),
            None,
        );
    }
}

#[test]
fn time_leaf_not_after_is_inclusive_at_whole_seconds() {
    let output = run("leaf-not-after-exact", T, true);
    let signature = signature(&output);
    assert_eq!(signature["time"]["at"], T - 2000);
    let verification = library("leaf-not-after-exact", T, true);
    assert_eq!(
        signer_path(&verification).certificates()[0].not_after(),
        DATE - 2000
    );
    assert_eq!(signature["timestamp"]["signing_time"], T - 2000);
    assert!(signature["timestamp"].get("fractional_seconds").is_none());
}

#[test]
fn time_leaf_fraction_after_not_after_is_expired() {
    let output = run("leaf-not-after-fraction", T, true);
    expired(
        &output,
        Some("fractional timestamp exceeds certificate validity"),
    );
    let details = details(&output);
    assert_eq!(details["validation_time"], T - 2000);
    assert_eq!(details["fractional_seconds"], "5");
    assert_eq!(
        details["certificate"]["subject"],
        "CN=SEC-09 leaf-not-after-fraction"
    );
    // TIME-013: no `required_eku`, `lifetime_signing` or `signing_time`.
    let names: Vec<_> = details.as_object().unwrap().keys().collect();
    assert_eq!(
        names,
        [
            "certificate",
            "fractional_seconds",
            "not_after",
            "validation_time"
        ]
    );
}

#[test]
fn time_leaf_fraction_inside_not_before_second_is_valid() {
    let output = run("leaf-not-before-fraction-inside", T, true);
    let signature = signature(&output);
    assert_eq!(signature["time"]["at"], T - 3000);
    let verification = library("leaf-not-before-fraction-inside", T, true);
    assert_eq!(
        signer_path(&verification).certificates()[0].not_before(),
        DATE - 3000
    );
    let timestamp = &signature["timestamp"];
    assert_eq!(timestamp["signing_time"], T - 3000);
    assert_eq!(timestamp["fractional_seconds"], "5");
}

#[test]
fn time_leaf_fraction_before_not_before_is_not_yet_valid() {
    let output = run("leaf-not-before-fraction-early", T, true);
    not_yet_valid(&output, None);
    assert_eq!(details(&output)["validation_time"], T - 3001);
    assert_eq!(details(&output)["not_before"], T - 3000);
}

fn intermediate_chain(signature: &Value) {
    let subjects: Vec<_> = signature["path"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["subject"].clone())
        .collect();
    assert_eq!(subjects.len(), 3);
    assert_eq!(
        subjects[1..],
        [json!("CN=SEC-09 intermediate"), json!("CN=rssig test root")]
    );
}

#[test]
fn time_intermediate_not_after_is_inclusive_at_whole_seconds() {
    let output = run("intermediate-not-after-exact", T, false);
    let signature = signature(&output);
    intermediate_chain(signature);
    assert_eq!(signature["time"]["at"], T - 2000);
    let verification = library("intermediate-not-after-exact", T, false);
    let path = signer_path(&verification);
    assert_eq!(path.certificates()[1].not_after(), DATE - 2000);
    assert_eq!(path.revocation().status, RevocationStatus::NotChecked);
    assert_eq!(policy_revocation(&output), "none");
}

#[test]
fn time_intermediate_fraction_after_not_after_is_expired() {
    let output = run("intermediate-not-after-fraction", T, false);
    expired(
        &output,
        Some("fractional timestamp exceeds certificate validity"),
    );
    let details = details(&output);
    assert_eq!(details["validation_time"], T - 2000);
    assert_eq!(details["fractional_seconds"], "5");
    assert_eq!(details["certificate"]["subject"], "CN=SEC-09 intermediate");
    assert_eq!(details["not_after"], T - 2000);
}

/// TIME-T005: the issuer expiring in the timestamp's second is skipped for a
/// same-key issuer valid at the fractional time, wherever each is embedded.
#[test]
fn time_fraction_after_not_after_selects_the_issuer_still_valid() {
    for file in [
        "intermediate-not-after-fraction-rollover.exe",
        "intermediate-rollover-not-after-fraction.exe",
        "rdp-intermediate-not-after-fraction-rollover.rdp",
    ] {
        let output = run_file(file, &[]);
        let signature = signature(&output);
        intermediate_chain(signature);
        assert_eq!(signature["time"]["at"], T - 2000, "{file}");
        let verification = library_file(file, &[]);
        assert_eq!(
            signer_path(&verification).certificates()[1].not_after(),
            DATE + 9000,
            "{file}"
        );
        assert_eq!(signature["timestamp"]["fractional_seconds"], "5", "{file}");
        // Both issuers are embedded: one expires in the timestamp's second.
        let expiring = first(&verification)
            .certificates()
            .iter()
            .filter(|c| c.not_after() == DATE - 2000)
            .count();
        assert_eq!(expiring, 1, "{file}");
    }
}

#[test]
fn time_fraction_after_not_after_selects_the_issuer_still_valid_with_revocation() {
    let file = "intermediate-not-after-fraction-rollover.exe";
    let crls = ["good.crl", "time-intermediate.crl"];
    let output = run_file(file, &crls);
    let signature = signature(&output);
    intermediate_chain(signature);
    let verification = library_file(file, &crls);
    let path = signer_path(&verification);
    assert_eq!(path.certificates()[1].not_after(), DATE + 9000);
    assert_eq!(path.revocation().status, RevocationStatus::Good);
    assert_eq!(policy_revocation(&output), "crl");
}

/// A configured anchor is not checked against the fraction: the timestamp is
/// the root's notAfter plus .5 seconds, for the signer's path and the TSA's.
#[test]
fn time_fraction_after_root_not_after_is_valid() {
    let output = run_file_at("root-not-after-fraction.exe", T + 10001, &[]);
    let signature = signature(&output);
    assert_eq!(signature["timestamp"]["signing_time"], T + 10000);
    assert_eq!(signature["timestamp"]["fractional_seconds"], "5");
    for path in [&signature["path"], &signature["timestamp"]["path"]] {
        let root = path.as_array().unwrap().last().unwrap();
        assert_eq!(root["subject"], "CN=rssig test root");
    }
    let verification = library_file_at("root-not-after-fraction.exe", T + 10001, &[]);
    for path in [signer_path(&verification), tsa_path(&verification)] {
        let root = path.anchor().unwrap();
        assert_eq!(root.subject().display, "CN=rssig test root");
        assert_eq!(root.not_after(), DATE + 10000);
    }
}

/// TIME-014: what is reported when a path fails the fractional comparison
/// and something else.
#[test]
fn time_fraction_expiry_is_reported_after_a_missing_key_cert_sign() {
    for label in [
        "chain-ca-usage-not-after-fraction",
        "chain-not-after-fraction-ca-usage",
    ] {
        let output = run(label, T, false);
        expect_failure(
            &output,
            1,
            "invalid_key_usage",
            "Invalid key usage",
            Some("certificate_chain"),
            Some("keyCertSign"),
        );
    }
}

#[test]
fn time_fraction_expiry_is_reported_after_revocation_on_the_same_path() {
    let file = "intermediate-not-after-fraction.exe";
    let output = run_file(file, &["good.crl", "time-intermediate-revoked-leaf.crl"]);
    assert_eq!(
        output.json["results"][0]["error"]["code"],
        "certificate_revoked"
    );
    // With no CRL for the leaf nothing is named: no CRL completes the path
    // (CRL-027).
    let output = run_file(file, &["good.crl"]);
    assert_eq!(
        output.json["results"][0]["error"]["code"],
        "revocation_unknown"
    );
    assert_eq!(details(&output)["certificates_without_crl"], json!([]));
}

#[test]
fn time_a_revoked_issuer_on_another_path_is_reported_over_fraction_expiry() {
    // The issuer valid at the fractional time is revoked by the root
    // (CRL-027: a revocation is reported over another path's failure).
    let output = run_file(
        "intermediate-not-after-fraction-rollover.exe",
        &[
            "good.crl",
            "time-intermediate.crl",
            "time-root-revoked-intermediate.crl",
        ],
    );
    assert_eq!(
        output.json["results"][0]["error"]["code"],
        "certificate_revoked"
    );
    assert_eq!(output.json["results"][0]["error"]["stage"], "revocation");
}

#[test]
fn time_fraction_expiry_is_reported_over_an_issuer_expired_earlier() {
    // The first embedded issuer expired before the timestamp's second; the
    // second, the one that passes at the whole second, is the one named.
    let output = run("intermediate-expired-then-not-after-fraction", T, false);
    expired(
        &output,
        Some("fractional timestamp exceeds certificate validity"),
    );
    let details = details(&output);
    assert_eq!(details["fractional_seconds"], "5");
    assert_eq!(details["not_after"], T - 2000);
}

#[test]
fn time_rdp_intermediate_fraction_after_not_after_is_expired() {
    let output = run_file("rdp-intermediate-not-after-fraction.rdp", &[]);
    expired(
        &output,
        Some("fractional timestamp exceeds certificate validity"),
    );
    let details = details(&output);
    assert_eq!(details["validation_time"], T - 2000);
    assert_eq!(details["fractional_seconds"], "5");
    assert_eq!(details["certificate"]["subject"], "CN=SEC-09 intermediate");
}

#[test]
fn time_tsa_intermediate_fraction_after_not_after_is_expired() {
    let output = run("tsa-intermediate-not-after-fraction", T, false);
    expired(
        &output,
        Some("fractional timestamp exceeds certificate validity"),
    );
    let details = details(&output);
    assert_eq!(details["validation_time"], T - 2000);
    assert_eq!(details["fractional_seconds"], "5");
    assert_eq!(
        details["certificate"]["subject"],
        "CN=SEC-09 TSA intermediate"
    );
    assert_eq!(details["not_after"], T - 2000);
}

#[test]
fn time_tsa_fraction_after_not_after_selects_the_issuer_still_valid() {
    let output = run("tsa-intermediate-not-after-fraction-rollover", T, false);
    let path = &signature(&output)["timestamp"]["path"];
    assert_eq!(path.as_array().unwrap().len(), 3);
    assert_eq!(path[1]["subject"], "CN=SEC-09 TSA intermediate");
    let verification = library("tsa-intermediate-not-after-fraction-rollover", T, false);
    let tsa = tsa_path(&verification);
    assert_eq!(tsa.validation_time(), T - 2000);
    assert_eq!(tsa.certificates().len(), 3);
    assert_eq!(tsa.certificates()[1].not_after(), DATE + 9000);
}

#[test]
fn time_intermediate_one_second_after_not_after_is_expired() {
    let output = run("intermediate-expired", T, false);
    expired(&output, Some("a certificate in the path has expired"));
    assert_eq!(details(&output)["validation_time"], T - 1999);
    assert_eq!(details(&output)["not_after"], T - 2000);
}

#[test]
fn time_intermediate_fraction_inside_not_before_second_is_valid() {
    let output = run("intermediate-not-before-fraction-inside", T, false);
    let signature = signature(&output);
    intermediate_chain(signature);
    assert_eq!(signature["time"]["at"], T - 3000);
    let verification = library("intermediate-not-before-fraction-inside", T, false);
    assert_eq!(
        signer_path(&verification).certificates()[1].not_before(),
        DATE - 3000
    );
    assert_eq!(signature["timestamp"]["fractional_seconds"], "5");
}

#[test]
fn time_intermediate_fraction_before_not_before_is_not_yet_valid() {
    let output = run("intermediate-not-before-fraction-early", T, false);
    not_yet_valid(&output, None);
    assert_eq!(details(&output)["validation_time"], T - 3001);
    assert_eq!(details(&output)["not_before"], T - 3000);
}

#[test]
fn time_untimestamped_signer_validity_is_inclusive_at_validation_time() {
    let output = run("untimestamped", T - 101, false);
    not_yet_valid(&output, None);
    assert_eq!(details(&output)["validation_time"], T - 101);
    assert_eq!(details(&output)["not_before"], T - 100);
    for time in [T - 100, T + 100] {
        let output = run("untimestamped", time, false);
        let signature = signature(&output);
        assert!(signature.get("timestamp").is_none());
        assert_eq!(
            signature["time"],
            json!({"at": time, "from": "validation_time"})
        );
        let verification = library("untimestamped", time, false);
        assert!(!signer_path(&verification).lifetime_signing());
    }
    let output = run("untimestamped", T + 101, false);
    expired(&output, None);
    assert_eq!(details(&output)["validation_time"], T + 101);
    assert_eq!(details(&output)["not_after"], T + 100);
}

#[test]
fn time_expired_signer_with_countersignature_is_validated_at_timestamp() {
    let output = run("counter-expired-timestamped", T, true);
    let signature = signature(&output);
    assert_eq!(signature["timestamp"]["kind"], "pkcs9_countersignature");
    assert_eq!(
        signature["time"],
        json!({"at": T - 5000, "from": "timestamp"})
    );
    let verification = library("counter-expired-timestamped", T, true);
    assert!(!signer_path(&verification).lifetime_signing());
}

#[test]
fn time_untimestamped_lifetime_failure_reports_no_signing_time() {
    let output = run("lifetime-untimestamped", T + 9001, false);
    expired(&output, None);
    let details = details(&output);
    assert_eq!(details["lifetime_signing"], true);
    assert_eq!(details["validation_time"], T + 9001);
    assert_eq!(details["not_after"], T + 9000);
    assert!(details.get("signing_time").is_none());
}

#[test]
fn time_lifetime_signing_rejects_intermediate_issued_after_signing() {
    let output = run("lifetime-intermediate-late", T, false);
    not_yet_valid(
        &output,
        Some("lifetime-signing certificate was not valid at the signing time"),
    );
    let details = details(&output);
    assert_eq!(details["lifetime_signing"], true);
    assert_eq!(details["signing_time"], T - 5000);
    assert_eq!(details["validation_time"], T);
    assert_eq!(details["not_before"], T - 4000);
    assert_eq!(details["required_eku"], "1.3.6.1.5.5.7.3.3");
    assert_eq!(details["certificate"]["subject"], "CN=SEC-09 intermediate");
}

#[test]
fn time_lifetime_signing_selects_issuer_valid_at_signing_time() {
    let output = run("lifetime-intermediate-rollover", T, false);
    let signature = signature(&output);
    intermediate_chain(signature);
    assert_eq!(signature["time"]["at"], T);
    let verification = library("lifetime-intermediate-rollover", T, false);
    let path = signer_path(&verification);
    assert!(path.lifetime_signing());
    // The first embedded issuer postdates signing; the path uses the second.
    assert_eq!(path.certificates()[1].not_before(), DATE - 9000);
    let embedded = first(&verification).certificates();
    assert_eq!(embedded[2].not_before(), DATE - 4000);
    assert_eq!(embedded[3].not_before(), DATE - 9000);
}

#[test]
fn time_signing_time_rejection_outranks_issuer_key_usage_in_either_order() {
    for label in [
        "lifetime-intermediate-late-ca-usage",
        "lifetime-intermediate-ca-usage-late",
    ] {
        let output = run(label, T, false);
        not_yet_valid(
            &output,
            Some("lifetime-signing certificate was not valid at the signing time"),
        );
        let details = details(&output);
        assert_eq!(details["signing_time"], T - 5000, "{label}");
        assert_eq!(details["not_before"], T - 4000, "{label}");
        assert_eq!(details["required_eku"], "1.3.6.1.5.5.7.3.3", "{label}");
        assert_eq!(
            details["certificate"]["subject"], "CN=SEC-09 intermediate",
            "{label}"
        );
    }
}

#[test]
fn time_signing_time_rejection_outranks_key_usage_within_one_path() {
    for (label, late) in [
        ("lifetime-chain-ca-usage-late", "CN=SEC-09 intermediate 1"),
        ("lifetime-chain-late-ca-usage", "CN=SEC-09 intermediate 0"),
    ] {
        let output = run(label, T, false);
        not_yet_valid(
            &output,
            Some("lifetime-signing certificate was not valid at the signing time"),
        );
        let details = details(&output);
        assert_eq!(details["signing_time"], T - 5000, "{label}");
        assert_eq!(details["not_before"], T - 4000, "{label}");
        assert_eq!(details["certificate"]["subject"], late, "{label}");
    }
}

fn revocation_failure(output: &Output, code: &str, title: &str) {
    expect_failure(output, 1, code, title, Some("revocation"), None);
}

#[test]
fn time_rdp_expired_signer_is_validated_at_timestamp() {
    let output = run_file("rdp-expired-timestamped.rdp", &["good.crl"]);
    let signature = signature(&output);
    assert_eq!(output.json["results"][0]["format"], "rdp_signed_settings");
    assert_eq!(signature["timestamp"]["signing_time"], T - 5000);
    assert_eq!(
        signature["time"],
        json!({"at": T - 5000, "from": "timestamp"})
    );
    assert_eq!(policy_revocation(&output), "crl");
    let verification = library_file("rdp-expired-timestamped.rdp", &["good.crl"]);
    let path = signer_path(&verification);
    assert!(!path.lifetime_signing());
    assert_eq!(path.revocation().status, RevocationStatus::Good);
}

#[test]
fn time_rdp_lifetime_signing_expired_signer_rejects_valid_timestamp() {
    let output = run_file("lifetime-rdp-expired.rdp", &["good.crl"]);
    expired(&output, None);
    let details = details(&output);
    assert_eq!(details["lifetime_signing"], true);
    assert_eq!(details["signing_time"], T - 5000);
    assert_eq!(details["validation_time"], T);
    assert_eq!(details["not_after"], T - 1000);
    assert_eq!(details["required_eku"], "1.3.6.1.5.5.7.3.3");
}

#[test]
fn time_nested_expired_signer_is_validated_at_timestamp() {
    let output = run_file("nested-expired-timestamped.exe", &["good.crl"]);
    expect_success(&output);
    let signatures = output.json["results"][0]["signatures"].as_array().unwrap();
    assert_eq!(signatures.len(), 2);
    assert_eq!(signatures[0]["nested_depth"], 0);
    assert!(signatures[0].get("timestamp").is_none());
    assert_eq!(signatures[0]["time"]["at"], T);
    assert_eq!(signatures[1]["nested_depth"], 1);
    assert_eq!(signatures[1]["timestamp"]["signing_time"], T - 5000);
    assert_eq!(
        signatures[1]["time"],
        json!({"at": T - 5000, "from": "timestamp"})
    );
    let verification = library_file("nested-expired-timestamped.exe", &["good.crl"]);
    let nested = verification.signatures()[1].result().unwrap();
    assert!(!nested.path().unwrap().lifetime_signing());
    assert_eq!(
        signatures[1]["signer"]["subject"],
        "CN=SEC-09 nested-expired-timestamped"
    );
}

#[test]
fn time_nested_lifetime_signing_expired_signer_rejects_file() {
    let output = run_file("lifetime-nested-expired.exe", &["good.crl"]);
    expired(&output, None);
    let details = details(&output);
    assert_eq!(details["lifetime_signing"], true);
    assert_eq!(details["signing_time"], T - 5000);
    assert_eq!(details["validation_time"], T);
    assert_eq!(details["not_after"], T - 1000);
    assert_eq!(
        details["certificate"]["subject"],
        "CN=SEC-09 lifetime-nested-expired"
    );
}

#[test]
fn time_lifetime_signing_through_intermediate_checks_revocation() {
    let crls = ["good.crl", "time-intermediate.crl"];
    let output = run_file("lifetime-intermediate-rollover.exe", &crls);
    let signature = signature(&output);
    intermediate_chain(signature);
    assert_eq!(policy_revocation(&output), "crl");
    assert_eq!(
        signature["time"],
        json!({"at": T, "from": "validation_time"})
    );
    let verification = library_file("lifetime-intermediate-rollover.exe", &crls);
    let path = signer_path(&verification);
    assert!(path.lifetime_signing());
    assert_eq!(path.revocation().status, RevocationStatus::Good);
    assert_eq!(path.certificates()[1].not_before(), DATE - 9000);

    // Without a CRL from the intermediate, the leaf's status is unknown.
    let output = run_file("lifetime-intermediate-rollover.exe", &["good.crl"]);
    revocation_failure(&output, "revocation_unknown", "Revocation status unknown");
    assert_eq!(details(&output)["lifetime_signing"], true);
    assert_eq!(details(&output)["signing_time"], T - 5000);
}

#[test]
fn time_lifetime_signing_time_check_runs_with_revocation_enabled() {
    let output = run_file(
        "lifetime-intermediate-late.exe",
        &["good.crl", "time-intermediate.crl"],
    );
    not_yet_valid(
        &output,
        Some("lifetime-signing certificate was not valid at the signing time"),
    );
    assert_eq!(
        details(&output)["certificate"]["subject"],
        "CN=SEC-09 intermediate"
    );
}

#[test]
fn time_revoked_leaf_is_reported_before_signing_time_on_the_same_path() {
    for file in [
        "lifetime-intermediate-late.exe",
        "lifetime-intermediate-rollover.exe",
    ] {
        let output = run_file(file, &["good.crl", "time-intermediate-revoked-leaf.crl"]);
        revocation_failure(&output, "certificate_revoked", "Certificate revoked");
        assert_eq!(details(&output)["lifetime_signing"], true, "{file}");
        assert_eq!(details(&output)["signing_time"], T - 5000, "{file}");
    }
}

#[test]
fn time_signing_time_rejection_outranks_revoked_issuer_on_another_path() {
    // Kept policy: the only issuer valid at signing is revoked, and the
    // rejection of the late issuer is the reported reason.
    let output = run_file(
        "lifetime-intermediate-rollover.exe",
        &[
            "time-root-revoked-intermediate.crl",
            "time-intermediate.crl",
        ],
    );
    not_yet_valid(
        &output,
        Some("lifetime-signing certificate was not valid at the signing time"),
    );
    let details = details(&output);
    assert_eq!(details["signing_time"], T - 5000);
    assert_eq!(details["not_before"], T - 4000);
    assert_eq!(details["certificate"]["subject"], "CN=SEC-09 intermediate");
}

#[test]
fn time_crl_freshness_is_reported_before_signer_time_checks() {
    // The TSA chain is verified first against the same store-wide CRLs, with
    // or without the lifetime EKU.
    for file in [
        "lifetime-before-not-before.exe",
        "timestamp-before-not-before.exe",
    ] {
        let output = run_file(file, &["expired.crl"]);
        revocation_failure(&output, "crl_expired", "CRL expired");
        assert_eq!(details(&output)["validation_time"], T, "{file}");
        assert!(details(&output).get("lifetime_signing").is_none(), "{file}");
    }
}

#[test]
fn time_lifetime_leaf_not_before_is_inclusive_at_signing_time() {
    let output = run("lifetime-leaf-not-before-exact", T, true);
    let signature = signature(&output);
    assert_eq!(signature["timestamp"]["signing_time"], T - 5000);
    assert_eq!(
        signature["time"],
        json!({"at": T, "from": "validation_time"})
    );
    let verification = library("lifetime-leaf-not-before-exact", T, true);
    let path = signer_path(&verification);
    assert!(path.lifetime_signing());
    assert_eq!(path.validation_time(), T);
    assert_eq!(path.certificates()[0].not_before(), DATE - 5000);

    let output = run("lifetime-leaf-not-before-early", T, true);
    not_yet_valid(
        &output,
        Some("lifetime-signing certificate was not valid at the signing time"),
    );
    assert_eq!(details(&output)["signing_time"], T - 5000);
    assert_eq!(details(&output)["not_before"], T - 4999);
}

#[test]
fn time_lifetime_intermediate_not_before_is_inclusive_at_signing_time() {
    let crls = ["good.crl", "time-intermediate.crl"];
    let output = run_file("lifetime-intermediate-not-before-exact.exe", &crls);
    let signature = signature(&output);
    intermediate_chain(signature);
    let verification = library_file("lifetime-intermediate-not-before-exact.exe", &crls);
    let path = signer_path(&verification);
    assert!(path.lifetime_signing());
    assert_eq!(path.revocation().status, RevocationStatus::Good);
    assert_eq!(policy_revocation(&output), "crl");
    assert_eq!(path.certificates()[1].not_before(), DATE - 5000);

    let output = run_file("lifetime-intermediate-not-before-early.exe", &crls);
    not_yet_valid(
        &output,
        Some("lifetime-signing certificate was not valid at the signing time"),
    );
    let details = details(&output);
    assert_eq!(details["signing_time"], T - 5000);
    assert_eq!(details["not_before"], T - 4999);
    assert_eq!(details["certificate"]["subject"], "CN=SEC-09 intermediate");
}

#[test]
fn time_lifetime_leaf_check_precedes_the_signer_path() {
    // TIME-009: the leaf is checked before any path is built, so neither its
    // issuer nor its revocation status is reached.
    for (file, crls) in [
        ("lifetime-leaf-late-intermediate.exe", &["good.crl"][..]),
        (
            "lifetime-leaf-late-intermediate.exe",
            &["good.crl", "time-intermediate-revoked-leaf.crl"][..],
        ),
        ("lifetime-leaf-late-unknown-issuer.exe", &[][..]),
        ("lifetime-leaf-late-unknown-issuer.exe", &["good.crl"][..]),
    ] {
        let output = run_file(file, crls);
        not_yet_valid(
            &output,
            Some("lifetime-signing certificate was not valid at the signing time"),
        );
        let details = details(&output);
        assert_eq!(details["signing_time"], T - 5000, "{file} {crls:?}");
        assert_eq!(details["not_before"], T - 4000, "{file} {crls:?}");
        assert_eq!(
            details["certificate"]["subject"],
            format!("CN=SEC-09 {}", file.trim_end_matches(".exe")),
            "{file} {crls:?}"
        );
    }
}

#[test]
fn time_signing_time_rejection_outranks_a_wrongly_signed_issuer_on_another_path() {
    // TIME-011: the issuer valid at signing is tried first and does not
    // verify; the one issued after signing is reported.
    for crls in [&[][..], &["good.crl", "time-intermediate.crl"][..]] {
        let output = run_file("lifetime-wrongly-signed-intermediate-late.exe", crls);
        not_yet_valid(
            &output,
            Some("lifetime-signing certificate was not valid at the signing time"),
        );
        let details = details(&output);
        assert_eq!(details["not_before"], T - 4000, "{crls:?}");
        assert_eq!(
            details["certificate"]["subject"], "CN=SEC-09 intermediate",
            "{crls:?}"
        );
    }
}

#[test]
fn time_signing_time_details_hold_both_times() {
    // TIME-013: `validation_time` is the validation time, `signing_time` the
    // instant the certificate was not valid at.
    let output = run_file_at("lifetime-intermediate-late.exe", T + 1000, &[]);
    not_yet_valid(
        &output,
        Some("lifetime-signing certificate was not valid at the signing time"),
    );
    let details = details(&output);
    assert_eq!(details["validation_time"], T + 1000);
    assert_eq!(details["signing_time"], T - 5000);
    assert_eq!(details["not_before"], T - 4000);
}

#[test]
fn time_builder_validity_errors_name_the_leaf() {
    // TIME-013: the path builder's own validity errors name the signer in
    // `certificate`; `not_before` and `not_after` are the failing issuer's.
    let output = run_file_at("lifetime-intermediate-late.exe", T - 5000, &[]);
    not_yet_valid(&output, Some("a certificate in the path is not yet valid"));
    let details = details(&output);
    assert_eq!(details["lifetime_signing"], true);
    assert_eq!(details["signing_time"], T - 5000);
    assert_eq!(details["validation_time"], T - 5000);
    assert_eq!(details["not_before"], T - 4000);
    assert_eq!(
        details["certificate"]["subject"],
        "CN=SEC-09 lifetime-intermediate-late"
    );

    let output = run_file("intermediate-expired.exe", &[]);
    expired(&output, Some("a certificate in the path has expired"));
    let details = self::details(&output);
    assert_eq!(details["validation_time"], T - 1999);
    assert_eq!(details["not_after"], T - 2000);
    assert_eq!(
        details["certificate"]["subject"],
        "CN=SEC-09 intermediate-expired"
    );
    assert!(details.get("lifetime_signing").is_none());
}

#[test]
fn time_tsa_chain_crl_errors_carry_no_lifetime_signing() {
    // TIME-012 and TIME-013: the TSA's chain is verified first, and its CRL
    // errors are its own, with or without the signer's lifetime EKU.
    for (crl, code, title) in [
        (
            "time-intermediate.crl",
            "revocation_unknown",
            "Revocation status unknown",
        ),
        (
            "bad-crl-not-yet-valid.crl",
            "crl_not_yet_valid",
            "CRL not yet valid",
        ),
        ("expired.crl", "crl_expired", "CRL expired"),
    ] {
        for file in [
            "lifetime-before-not-before.exe",
            "timestamp-before-not-before.exe",
        ] {
            let output = run_file(file, &[crl]);
            revocation_failure(&output, code, title);
            let details = details(&output);
            assert_eq!(details["required_eku"], "1.3.6.1.5.5.7.3.8", "{file} {crl}");
            assert_eq!(
                details["certificate"]["subject"], "CN=rssig test TSA",
                "{file} {crl}"
            );
            assert!(details.get("lifetime_signing").is_none(), "{file} {crl}");
            assert!(details.get("signing_time").is_none(), "{file} {crl}");
        }
    }
}

#[test]
fn time_ambiguous_issuer_keys_keeps_the_lifetime_signing_details() {
    // TIME-013: the rejection after path selection (CRL-008) is the lifetime
    // signer's, as the search's errors are.
    for (file, signed_at) in [
        ("lifetime-self-issued-rollover.exe", Some(T - 5000)),
        ("lifetime-self-issued-rollover-untimestamped.exe", None),
    ] {
        // Only the CRLs, which name no key, stand against the path.
        let output = run_file(file, &[]);
        signature(&output);
        assert!(signer_path(&library_file(file, &[])).lifetime_signing());

        let output = run_file(file, &["time-root.crl", "time-self-issued-rollover.crl"]);
        expect_failure(
            &output,
            1,
            "certificate_chain_invalid",
            "Invalid certificate chain",
            Some("certificate_chain"),
            None,
        );
        let details = details(&output);
        assert_eq!(details["reason"], "ambiguous_issuer_keys", "{file}");
        assert_eq!(details["lifetime_signing"], true, "{file}");
        assert_eq!(
            details.get("signing_time"),
            signed_at.map(|at| json!(at)).as_ref(),
            "{file}"
        );
    }
    // A signer without the lifetime EKU has neither.
    let output = run_fixture(
        "good-path-self-issued-rollover.exe",
        &[
            "verify",
            "--no-system-roots",
            "--roots",
            "fixtures/path-root.der",
            "--crl",
            "fixtures/path-root.crl",
            "--crl",
            "fixtures/path-rollover.crl",
            "--time",
            "1800000000",
        ],
    );
    let details = details(&output);
    assert_eq!(details["reason"], "ambiguous_issuer_keys");
    assert!(details.get("lifetime_signing").is_none());
    assert!(details.get("signing_time").is_none());
}

/// TIME-017 and TIME-016 (TSA-T013): a TSA whose CRL lists it after its
/// token's genTime for superseded keeps the token valid, and a warning of
/// the signature names the listing on the timestamp's path: the TSA, the CRL
/// by the SHA-256 the result's `crls` give, the revocationDate and the
/// reason, typed in the library result too. The signer's path has no
/// warning, and the same listing at the genTime revokes the TSA.
#[test]
fn time_017_a_tsa_revoked_after_its_token_time_is_valid_and_named() {
    let crl = "time-root-revoked-tsa-superseded-after.crl";
    let output = run_file("expired-timestamped.exe", &[crl]);
    let signer = signature(&output);
    let tsa = &signer["timestamp"]["path"];
    let verification = library_file("expired-timestamped.exe", &[crl]);
    let crls = verification.crls();
    assert_eq!(crls.len(), 1);
    assert_eq!(tsa[0]["subject"], "CN=rssig test TSA");
    // The one warning is of the timestamp's path: the signer's has none.
    assert_eq!(
        signer["warnings"],
        json!([{
            "code": "revoked_after_signing",
            "path": "timestamp",
            "certificate_sha256": tsa[0]["sha256"],
            "crl_sha256": crls[0].sha256(),
            "revocation_time": 1_799_995_001u64,
            "reason": "superseded",
        }])
    );
    assert_eq!(signer["timestamp"]["signing_time"], 1_799_995_000u64);
    let named = first(&verification).warnings();
    assert_eq!(named.len(), 1);
    let Warning::RevokedAfterSigning {
        path,
        crl_sha256,
        revocation_time,
        reason,
        ..
    } = &named[0]
    else {
        panic!("{:?}", named[0]);
    };
    assert_eq!(*path, WarnedPath::Timestamp);
    assert_eq!(
        *reason,
        rssig_engine::domain::DatedRevocationReason::Superseded
    );
    assert_eq!(*revocation_time, 1_799_995_001);
    assert_eq!(crl_sha256, crls[0].sha256());
    let at = run_file(
        "expired-timestamped.exe",
        &["time-root-revoked-tsa-superseded-at-gen-time.crl"],
    );
    revocation_failure(&at, "certificate_revoked", "Certificate revoked");
    assert_eq!(details(&at)["certificate"]["subject"], "CN=rssig test TSA");
}

/// TIME-015 and TIME-016 (TIME-T012): a timestamped signer whose CRL lists it
/// after the signing time for superseded verifies, and a warning of the
/// signature names the listing on the signer's path: the signer, the CRL by
/// the SHA-256 the result's `crls` give, the revocationDate and the reason,
/// typed in the library result too. The TSA's path, a listing that revokes,
/// and an ordinary success have no such warning.
#[test]
fn time_015_a_signer_revoked_after_signing_is_valid_and_named() {
    let crl = "time-root-revoked-leaf-superseded-after.crl";
    let output = run_file("expired-timestamped.exe", &[crl]);
    let signer = signature(&output);
    let verification = library_file("expired-timestamped.exe", &[crl]);
    let crls = verification.crls();
    assert_eq!(crls.len(), 1);
    // The one warning is of the signer's path: the TSA is not listed, so
    // the timestamp's path has none.
    assert_eq!(
        signer["warnings"],
        json!([{
            "code": "revoked_after_signing",
            "path": "signer",
            "certificate_sha256": signer["path"][0]["sha256"],
            "crl_sha256": crls[0].sha256(),
            "revocation_time": 1_799_995_001u64,
            "reason": "superseded",
        }])
    );
    assert_eq!(signer["timestamp"]["signing_time"], 1_799_995_000u64);
    // The library's result carries the same.
    let named = first(&verification).warnings();
    assert_eq!(named.len(), 1);
    let Warning::RevokedAfterSigning {
        path,
        crl_sha256,
        revocation_time,
        invalidity_time,
        reason,
        ..
    } = &named[0]
    else {
        panic!("{:?}", named[0]);
    };
    assert_eq!(*path, WarnedPath::Signer);
    assert_eq!(
        *reason,
        rssig_engine::domain::DatedRevocationReason::Superseded
    );
    assert_eq!(*revocation_time, 1_799_995_001);
    assert_eq!(crl_sha256, crls[0].sha256());
    // `invalidity_time` is left out without an invalidityDate, and written
    // when the entry has one, in JSON and in the library's result.
    assert!(signer["warnings"][0].get("invalidity_time").is_none());
    assert_eq!(*invalidity_time, None);
    let crl = "time-root-revoked-leaf-superseded-after-invalid-after.crl";
    let invalid = run_file("expired-timestamped.exe", &[crl]);
    let listed = &signature(&invalid)["warnings"][0];
    assert_eq!(listed["code"], "revoked_after_signing");
    assert_eq!(listed["path"], "signer");
    assert_eq!(listed["revocation_time"], 1_799_995_002u64);
    assert_eq!(listed["invalidity_time"], 1_799_995_001u64);
    let verification = library_file("expired-timestamped.exe", &[crl]);
    let named = first(&verification).warnings();
    assert!(matches!(
        named[0],
        Warning::RevokedAfterSigning {
            path: WarnedPath::Signer,
            invalidity_time: Some(1_799_995_001),
            ..
        }
    ));
    // Without a listing, the signature has no warning.
    let good = run_file("expired-timestamped.exe", &["good.crl"]);
    assert_eq!(signature(&good)["warnings"], json!([]));
    // The same listing of an untimestamped signer revokes.
    let untimestamped = run_file(
        "untimestamped.exe",
        &["time-root-revoked-leaf-superseded-after.crl"],
    );
    expect_failure(
        &untimestamped,
        1,
        "certificate_revoked",
        "Certificate revoked",
        Some("revocation"),
        None,
    );
}

/// TIME-015 and TIME-017 (TIME-T017): a CRL that lists the timestamped
/// signer, or the TSA, twice (CRL-064) is read entry by entry. Two entries
/// that each qualify keep the signature valid, and the first is named
/// (TIME-016); one entry that would revoke on its own (keyCompromise, or a
/// date before the token's time) revokes in either order, so a reader of one
/// entry, the first or the last, fails here.
#[test]
fn time_015_and_time_017_read_every_entry_of_a_certificate_listed_twice() {
    // Each discounted CRL holds both entries for the one serial it names.
    for (crl, which, path, serial, reason) in [
        (
            "time-root-revoked-leaf-twice-superseded-and-cessation-after.crl",
            "signer",
            "/path",
            "0386",
            "superseded",
        ),
        (
            "time-root-revoked-tsa-twice-unspecified-and-superseded-after.crl",
            "timestamp",
            "/timestamp/path",
            "03",
            "unspecified",
        ),
    ] {
        let output = run_file("expired-timestamped.exe", &[crl]);
        let signer = signature(&output);
        let path = signer.pointer(path).unwrap();
        let verification = library_file("expired-timestamped.exe", &[crl]);
        let crls = verification.crls();
        assert_eq!(crls.len(), 1, "{crl}");
        assert_eq!(crls[0].sha256(), fixture_sha256(crl), "{crl}");
        // The fixture is what the case assumes: two entries for the serial.
        let entries = fixture_crl(crl).tbs_cert_list.revoked_certificates.unwrap();
        assert_eq!(entries.len(), 2, "{crl}");
        assert!(
            entries.iter().all(|entry| {
                entry
                    .serial_number
                    .as_bytes()
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect::<String>()
                    == serial
            }),
            "{crl}"
        );
        assert_eq!(
            entries
                .iter()
                .map(|entry| entry.revocation_date.to_unix_duration().as_secs())
                .collect::<Vec<_>>(),
            [1_799_995_001, 1_799_995_002],
            "{crl}"
        );
        assert_eq!(
            signer["warnings"],
            json!([{
                "code": "revoked_after_signing",
                "path": which,
                "certificate_sha256": path[0]["sha256"],
                "crl_sha256": crls[0].sha256(),
                "revocation_time": 1_799_995_001u64,
                "reason": reason,
            }]),
            "{crl}"
        );
    }
    for (crl, subject) in [
        (
            "time-root-revoked-leaf-twice-superseded-then-key-compromise-after.crl",
            "CN=SEC-09 expired-timestamped",
        ),
        (
            "time-root-revoked-leaf-twice-key-compromise-then-superseded-after.crl",
            "CN=SEC-09 expired-timestamped",
        ),
        (
            "time-root-revoked-tsa-twice-unspecified-after-then-superseded-before-gen-time.crl",
            "CN=rssig test TSA",
        ),
        (
            "time-root-revoked-tsa-twice-superseded-before-then-unspecified-after-gen-time.crl",
            "CN=rssig test TSA",
        ),
    ] {
        let output = run_file("expired-timestamped.exe", &[crl]);
        revocation_failure(&output, "certificate_revoked", "Certificate revoked");
        assert_eq!(details(&output)["certificate"]["subject"], subject, "{crl}");
        assert_eq!(
            details(&output)["crl"]["sha256"],
            fixture_sha256(crl),
            "{crl}"
        );
        // The error names both entries that list the certificate, as the
        // CRL holds them (CRL-065).
        let entries = fixture_crl(crl).tbs_cert_list.revoked_certificates.unwrap();
        assert_eq!(entries.len(), 2, "{crl}");
        let named = details(&output)["crl_entries"].as_array().unwrap();
        assert_eq!(named.len(), 2, "{crl}");
        for (named, entry) in named.iter().zip(&entries) {
            assert_eq!(
                named["revocation_time"],
                entry.revocation_date.to_unix_duration().as_secs(),
                "{crl}"
            );
            assert_eq!(
                named["extensions"].as_array().unwrap().len(),
                entry.crl_entry_extensions.as_ref().map_or(0, Vec::len),
                "{crl}"
            );
        }
    }
}
