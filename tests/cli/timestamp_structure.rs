//! TSA-T001 committed timestamp structure, binding and TSA certificate cases.

use super::support::*;

/// TSA-009's message when the TSA EKU holds more than timeStamping.
const EXCLUSIVE_MESSAGE: &str = "TSA EKU must contain only timeStamping";
/// TSA-009's message when, under `--require-critical-tsa-eku`, the TSA EKU
/// holds only timeStamping but is not critical.
const CRITICAL_MESSAGE: &str = "TSA EKU must be critical under --require-critical-tsa-eku";

/// `TRUSTED` with TSA-003's critical-TSA-EKU policy.
fn strict() -> Vec<&'static str> {
    let mut args = TRUSTED.to_vec();
    args.insert(1, "--require-critical-tsa-eku");
    args
}

#[test]
fn tsa_version() {
    let output = run_fixture("tsa-version.exe", TRUSTED);
    assert_eq!(output.exit_code, 1);
    let error = &output.json["results"][0]["error"];
    assert_eq!(error["code"], "invalid_timestamp");
    assert_eq!(error["stage"], "timestamp");
}

#[test]
fn tsa_policy() {
    let output = run_fixture("tsa-policy.exe", TRUSTED);
    assert_eq!(output.exit_code, 1);
    let error = &output.json["results"][0]["error"];
    assert_eq!(error["code"], "invalid_timestamp");
    assert_eq!(error["stage"], "timestamp");
}

/// TSA-005 (TSA-T011): a policy `2a 80 01` is not a DER OID, though const-oid
/// reads it as 1.2.1.
#[test]
fn tsa_policy_nonminimal() {
    let output = run_fixture("tsa-policy-nonminimal.exe", TRUSTED);
    assert_eq!(output.exit_code, 1);
    let error = &output.json["results"][0]["error"];
    assert_eq!(error["code"], "invalid_timestamp");
    assert_eq!(error["stage"], "timestamp");
}

/// TSA-005 (TSA-T011): a policy `2a 03`, the DER OID 1.2.3, verifies though
/// const-oid refuses it for its two octets.
#[test]
fn tsa_good_policy_short() {
    let output = run_fixture("tsa-good-policy-short.exe", TRUSTED);
    expect_success(&output);
    let ts = &output.json["results"][0]["signatures"][0]["timestamp"];
    assert_eq!(ts["signing_time"], 1800000000u64);
    assert_eq!(ts["kind"], "rfc3161");
    assert_eq!(output.json["results"][0]["policy"]["revocation"], "crl");
}

/// TSA-005 (TSA-T011): a policy that is a DER OID but has an arc of 2^128 is
/// rejected, as const-oid rejected it: no report can write the arc exactly.
#[test]
fn tsa_policy_arc_past_128_bits() {
    let output = run_fixture("tsa-policy-arc-too-wide.exe", TRUSTED);
    assert_eq!(output.exit_code, 1);
    let error = &output.json["results"][0]["error"];
    assert_eq!(error["code"], "invalid_timestamp");
    assert_eq!(error["stage"], "timestamp");
}

/// TSA-005 (TSA-T011): a policy of 41 content octets verifies though const-oid
/// refuses more than 39.
#[test]
fn tsa_good_policy_long() {
    let output = run_fixture("tsa-good-policy-long.exe", TRUSTED);
    expect_success(&output);
    let ts = &output.json["results"][0]["signatures"][0]["timestamp"];
    assert_eq!(ts["signing_time"], 1800000000u64);
    assert_eq!(ts["kind"], "rfc3161");
}

/// TSA-005 (TSA-T011): a policy with an arc past `u32::MAX` verifies though
/// const-oid refuses it.
#[test]
fn tsa_good_policy_wide_arc() {
    let output = run_fixture("tsa-good-policy-wide-arc.exe", TRUSTED);
    expect_success(&output);
    let ts = &output.json["results"][0]["signatures"][0]["timestamp"];
    assert_eq!(ts["signing_time"], 1800000000u64);
    assert_eq!(ts["kind"], "rfc3161");
}

/// TSA-005 (TSA-T011): a policy whose first sub-identifier takes two octets
/// (2.999.1) verifies though const-oid refuses a first one of 120 or more.
#[test]
fn tsa_good_policy_root_arc_two() {
    let output = run_fixture("tsa-good-policy-root-2.exe", TRUSTED);
    expect_success(&output);
    let ts = &output.json["results"][0]["signatures"][0]["timestamp"];
    assert_eq!(ts["signing_time"], 1800000000u64);
    assert_eq!(ts["kind"], "rfc3161");
}

#[test]
fn tsa_serial_negative() {
    let output = run_fixture("tsa-serial-negative.exe", TRUSTED);
    assert_eq!(output.exit_code, 1);
    let error = &output.json["results"][0]["error"];
    assert_eq!(error["code"], "invalid_timestamp");
    assert_eq!(error["stage"], "timestamp");
}

#[test]
fn tsa_serial_nonminimal() {
    let output = run_fixture("tsa-serial-nonminimal.exe", TRUSTED);
    assert_eq!(output.exit_code, 1);
    let error = &output.json["results"][0]["error"];
    assert_eq!(error["code"], "invalid_timestamp");
    assert_eq!(error["stage"], "timestamp");
}

#[test]
fn tsa_time_tag() {
    let output = run_fixture("tsa-time-tag.exe", TRUSTED);
    assert_eq!(output.exit_code, 1);
    let error = &output.json["results"][0]["error"];
    assert_eq!(error["code"], "invalid_timestamp");
    assert_eq!(error["stage"], "timestamp");
}

#[test]
fn tsa_unknown() {
    let output = run_fixture("tsa-unknown.exe", TRUSTED);
    assert_eq!(output.exit_code, 1);
    let error = &output.json["results"][0]["error"];
    assert_eq!(error["code"], "invalid_timestamp");
    assert_eq!(error["stage"], "timestamp");
}

#[test]
fn tsa_order() {
    let output = run_fixture("tsa-order.exe", TRUSTED);
    assert_eq!(output.exit_code, 1);
    let error = &output.json["results"][0]["error"];
    assert_eq!(error["code"], "invalid_timestamp");
    assert_eq!(error["stage"], "timestamp");
}

#[test]
fn tsa_duplicate_optional() {
    let output = run_fixture("tsa-duplicate-optional.exe", TRUSTED);
    assert_eq!(output.exit_code, 1);
    let error = &output.json["results"][0]["error"];
    assert_eq!(error["code"], "invalid_timestamp");
    assert_eq!(error["stage"], "timestamp");
}

#[test]
fn tsa_ordering_false() {
    let output = run_fixture("tsa-ordering-false.exe", TRUSTED);
    assert_eq!(output.exit_code, 1);
    let error = &output.json["results"][0]["error"];
    assert_eq!(error["code"], "invalid_timestamp");
    assert_eq!(error["stage"], "timestamp");
}

#[test]
fn tsa_nonce_negative() {
    let output = run_fixture("tsa-nonce-negative.exe", TRUSTED);
    assert_eq!(output.exit_code, 1);
    let error = &output.json["results"][0]["error"];
    assert_eq!(error["code"], "invalid_timestamp");
    assert_eq!(error["stage"], "timestamp");
}

#[test]
fn tsa_accuracy_range() {
    let output = run_fixture("tsa-accuracy-range.exe", TRUSTED);
    assert_eq!(output.exit_code, 1);
    let error = &output.json["results"][0]["error"];
    assert_eq!(error["code"], "invalid_timestamp");
    assert_eq!(error["stage"], "timestamp");
}

#[test]
fn tsa_accuracy_order() {
    let output = run_fixture("tsa-accuracy-order.exe", TRUSTED);
    assert_eq!(output.exit_code, 1);
    let error = &output.json["results"][0]["error"];
    assert_eq!(error["code"], "invalid_timestamp");
    assert_eq!(error["stage"], "timestamp");
}

#[test]
fn tsa_accuracy_unknown() {
    let output = run_fixture("tsa-accuracy-unknown.exe", TRUSTED);
    assert_eq!(output.exit_code, 1);
    let error = &output.json["results"][0]["error"];
    assert_eq!(error["code"], "invalid_timestamp");
    assert_eq!(error["stage"], "timestamp");
}

/// TSA-006: a `tsa` name the TSA certificate does not carry is
/// `invalid_timestamp`, with the name and the certificate in the details.
fn expect_tsa_name_mismatch(fixture: &str, tsa_name: &str) {
    let output = run_fixture(fixture, TRUSTED);
    assert_eq!(output.exit_code, 1, "{fixture}");
    let error = &output.json["results"][0]["error"];
    assert_eq!(error["code"], "invalid_timestamp", "{fixture}");
    assert_eq!(error["stage"], "timestamp", "{fixture}");
    assert_eq!(error["details"]["reason"], "tsa_name_mismatch", "{fixture}");
    assert_eq!(error["details"]["tsa_name"], tsa_name, "{fixture}");
    assert_eq!(
        error["details"]["certificate"]["subject"], "CN=rssig test TSA",
        "{fixture}"
    );
}

/// The hex DER of a short TLV whose body is `body` in hex.
fn tlv_hex(tag: u8, body: &str) -> String {
    assert!(body.len() / 2 < 128, "short form only");
    format!("{tag:02x}{:02x}{body}", body.len() / 2)
}

/// The hex DER of a dNSName GeneralName.
fn dns_name(name: &str) -> String {
    tlv_hex(0x82, &hex(name.as_bytes()))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn tsa_tsa() {
    // A dNSName, and the TSA certificate has no subjectAltName.
    expect_tsa_name_mismatch("tsa-tsa.exe", &dns_name("tsa.example.invalid"));
}

#[test]
fn tsa_name_mismatch() {
    // A directoryName ([4] EXPLICIT Name) naming another TSA: SEQUENCE {
    // SET { SEQUENCE { commonName, UTF8String "rssig other TSA" } } }.
    let attribute = tlv_hex(
        0x30,
        &(tlv_hex(0x06, "550403") + &tlv_hex(0x0c, &hex(b"rssig other TSA"))),
    );
    let name = tlv_hex(0xa4, &tlv_hex(0x30, &tlv_hex(0x31, &attribute)));
    expect_tsa_name_mismatch("tsa-name-mismatch.exe", &name);
}

/// TSA-006 needs no trust: integrity-only verification matches the name too.
#[test]
fn tsa_name_mismatch_integrity_only() {
    let output = run_fixture("tsa-name-mismatch.exe", INTEGRITY);
    assert_eq!(output.exit_code, 1);
    let error = &output.json["results"][0]["error"];
    assert_eq!(error["code"], "invalid_timestamp");
    assert_eq!(error["details"]["reason"], "tsa_name_mismatch");
    let output = run_fixture("tsa-good-name.exe", INTEGRITY);
    assert_eq!(output.exit_code, 0);
}

/// TSA-008: the name is matched before any certificate path is built, so a
/// mismatch is reported though the configured root trusts neither the TSA
/// nor the signer.
#[test]
fn tsa_name_mismatch_before_any_path() {
    let output = run_fixture(
        "tsa-name-mismatch.exe",
        &[
            "verify",
            "--no-system-roots",
            "--roots",
            "fixtures/unrelated-root.der",
            "--no-revocation",
            "--time",
            "1800000000",
        ],
    );
    assert_eq!(output.exit_code, 1);
    let error = &output.json["results"][0]["error"];
    assert_eq!(error["details"]["reason"], "tsa_name_mismatch", "{error}");
    // The same root fails the path of the good pair.
    let output = run_fixture(
        "tsa-good-name.exe",
        &[
            "verify",
            "--no-system-roots",
            "--roots",
            "fixtures/unrelated-root.der",
            "--no-revocation",
            "--time",
            "1800000000",
        ],
    );
    assert_eq!(output.json["results"][0]["error"]["code"], "untrusted_root");
}

/// TSA-006 after TSA-002: the name is matched against the certificate whose
/// signature verified the token, so a token that fails its own verification
/// reports that, not a name mismatch.
#[test]
fn tsa_name_mismatch_bad_signature() {
    let output = run_fixture("tsa-name-mismatch-bad-signature.exe", TRUSTED);
    assert_eq!(output.exit_code, 1);
    let error = &output.json["results"][0]["error"];
    assert_eq!(error["code"], "content_digest_mismatch");
    assert_eq!(error["stage"], "cms");
    assert!(error["details"].get("reason").is_none(), "{error}");
}

#[test]
fn tsa_san_mismatch() {
    expect_tsa_name_mismatch("tsa-san-mismatch.exe", &dns_name("other.example.invalid"));
}

/// TSA-006: a `tsa` name the TSA certificate carries verifies like
/// `tsa-good.exe`.
fn expect_tsa_name_match(fixture: &str) {
    let output = run_fixture(fixture, TRUSTED);
    expect_success(&output);
    let ts = &output.json["results"][0]["signatures"][0]["timestamp"];
    assert_eq!(ts["signing_time"], 1800000000u64, "{fixture}");
    assert_eq!(ts["kind"], "rfc3161", "{fixture}");
    assert_eq!(ts["signer"]["subject"], "CN=rssig test TSA", "{fixture}");
    assert_eq!(
        output.json["results"][0]["policy"]["revocation"], "crl",
        "{fixture}"
    );
}

#[test]
fn tsa_good_name() {
    expect_tsa_name_match("tsa-good-name.exe");
}

#[test]
fn tsa_good_name_case() {
    expect_tsa_name_match("tsa-good-name-case.exe");
}

/// TSA-006, CRL-T127: a `tsa` directoryName that differs from the TSA
/// subject only in a no-break space (U+00A0) for a space names another TSA,
/// as OpenSSL's `X509_NAME_cmp` folds ASCII white space only.
#[test]
fn tsa_name_with_a_non_ascii_space() {
    let attribute = tlv_hex(
        0x30,
        &(tlv_hex(0x06, "550403") + &tlv_hex(0x0c, &hex("rssig\u{a0}test TSA".as_bytes()))),
    );
    let name = tlv_hex(0xa4, &tlv_hex(0x30, &tlv_hex(0x31, &attribute)));
    expect_tsa_name_mismatch("tsa-name-non-ascii-space.exe", &name);
}

#[test]
fn tsa_good_san() {
    expect_tsa_name_match("tsa-good-san.exe");
}

/// TSA-006: a name after 16,384 others in the subjectAltName is found.
#[test]
fn tsa_good_san_many() {
    expect_tsa_name_match("tsa-good-san-many.exe");
}

/// TSA-008: a subjectAltName that does not decode is named as PATH-013 names
/// one on a path, though the name before its malformed one would match.
#[test]
fn tsa_san_malformed() {
    for mode in [TRUSTED, INTEGRITY] {
        let output = run_fixture("tsa-san-malformed.exe", mode);
        assert_eq!(output.exit_code, 1);
        let error = &output.json["results"][0]["error"];
        assert_eq!(error["code"], "invalid_timestamp");
        assert_eq!(error["stage"], "timestamp");
        let details = &error["details"];
        assert_eq!(details["reason"], "malformed_extension");
        assert_eq!(details["extension"], "2.5.29.17");
        assert_eq!(details["certificate"]["subject"], "CN=rssig test TSA");
        assert_eq!(
            details["certificate"]["sha256"],
            details["certificate_sha256"]
        );
    }
}

#[test]
fn tsa_extensions() {
    let output = run_fixture("tsa-extensions.exe", TRUSTED);
    assert_eq!(output.exit_code, 1);
    let error = &output.json["results"][0]["error"];
    assert_eq!(error["code"], "invalid_timestamp");
    assert_eq!(error["stage"], "timestamp");
}

#[test]
fn tsa_duplicate_rfc() {
    let output = run_fixture("tsa-duplicate-rfc.exe", TRUSTED);
    assert_eq!(output.exit_code, 1);
    let error = &output.json["results"][0]["error"];
    assert_eq!(error["code"], "invalid_timestamp");
    assert_eq!(error["stage"], "timestamp");
}

#[test]
fn tsa_duplicate_counter() {
    let output = run_fixture("tsa-duplicate-counter.exe", TRUSTED);
    assert_eq!(output.exit_code, 1);
    let error = &output.json["results"][0]["error"];
    assert_eq!(error["code"], "invalid_timestamp");
    assert_eq!(error["stage"], "timestamp");
}

#[test]
fn tsa_duplicate_eku_rfc() {
    // Two timestamps are counted before the first token is judged (TSA-004).
    let output = run_fixture("tsa-duplicate-eku-rfc.exe", TRUSTED);
    assert_eq!(output.exit_code, 1);
    let error = &output.json["results"][0]["error"];
    assert_eq!(error["code"], "invalid_timestamp");
    assert_eq!(error["stage"], "timestamp");
}

#[test]
fn tsa_duplicate_eku_counter() {
    let output = run_fixture("tsa-duplicate-eku-counter.exe", TRUSTED);
    assert_eq!(output.exit_code, 1);
    let error = &output.json["results"][0]["error"];
    assert_eq!(error["code"], "invalid_timestamp");
    assert_eq!(error["stage"], "timestamp");
}

#[test]
fn tsa_mixed() {
    let output = run_fixture("tsa-mixed.exe", TRUSTED);
    assert_eq!(output.exit_code, 1);
    let error = &output.json["results"][0]["error"];
    assert_eq!(error["code"], "invalid_timestamp");
    assert_eq!(error["stage"], "timestamp");
}

#[test]
fn tsa_mixed_reverse() {
    let output = run_fixture("tsa-mixed-reverse.exe", TRUSTED);
    assert_eq!(output.exit_code, 1);
    let error = &output.json["results"][0]["error"];
    assert_eq!(error["code"], "invalid_timestamp");
    assert_eq!(error["stage"], "timestamp");
}

#[test]
fn tsa_aliases() {
    let output = run_fixture("tsa-aliases.exe", TRUSTED);
    assert_eq!(output.exit_code, 1);
    let error = &output.json["results"][0]["error"];
    assert_eq!(error["code"], "invalid_timestamp");
    assert_eq!(error["stage"], "timestamp");
}

#[test]
fn tsa_multi_value() {
    let output = run_fixture("tsa-multi-value.exe", TRUSTED);
    assert_eq!(output.exit_code, 1);
    let error = &output.json["results"][0]["error"];
    assert_eq!(error["code"], "invalid_timestamp");
    assert_eq!(error["stage"], "timestamp");
}

/// TSA-003: by default an extKeyUsage holding only timeStamping verifies
/// although it is not critical, and the result says the critical bit was
/// not required (POLICY-005).
#[test]
fn tsa_eku_noncritical() {
    let output = run_fixture("tsa-eku-noncritical.exe", TRUSTED);
    expect_success(&output);
    let result = &output.json["results"][0];
    assert_eq!(result["policy"]["require_critical_tsa_eku"], false);
    let ts = &result["signatures"][0]["timestamp"];
    assert_eq!(ts["kind"], "rfc3161");
    assert_eq!(output.json["results"][0]["policy"]["revocation"], "crl");
}

/// TSA-003 under the critical-TSA-EKU policy: the same certificate fails
/// because its EKU is not critical, and the error names why (TSA-009).
#[test]
fn tsa_strict_eku_noncritical() {
    let output = run_fixture("tsa-eku-noncritical.exe", &strict());
    assert_eq!(output.exit_code, 1);
    let error = &output.json["results"][0]["error"];
    assert_eq!(error["code"], "invalid_eku");
    assert_eq!(error["stage"], "timestamp");
    assert_eq!(error["message"], CRITICAL_MESSAGE);
    assert_eq!(error["details"]["reason"], "tsa_eku_not_critical");
}

/// TSA-003: a non-critical extKeyUsage that also holds codeSigning still
/// fails by default, on exclusivity.
#[test]
fn tsa_eku_mixed_noncritical() {
    let output = run_fixture("tsa-eku-mixed-noncritical.exe", TRUSTED);
    assert_eq!(output.exit_code, 1);
    let error = &output.json["results"][0]["error"];
    assert_eq!(error["code"], "invalid_eku");
    assert_eq!(error["stage"], "timestamp");
    assert_eq!(error["message"], EXCLUSIVE_MESSAGE);
    assert_eq!(error["details"]["reason"], "tsa_eku_not_exclusive");
}

/// TSA-009: exclusivity is judged first, so under the critical-TSA-EKU
/// policy an extKeyUsage that is neither critical nor exclusive reports
/// `tsa_eku_not_exclusive`.
#[test]
fn tsa_strict_eku_mixed_noncritical() {
    let output = run_fixture("tsa-eku-mixed-noncritical.exe", &strict());
    assert_eq!(output.exit_code, 1);
    let error = &output.json["results"][0]["error"];
    assert_eq!(error["code"], "invalid_eku");
    assert_eq!(error["stage"], "timestamp");
    assert_eq!(error["message"], EXCLUSIVE_MESSAGE);
    assert_eq!(error["details"]["reason"], "tsa_eku_not_exclusive");
}

#[test]
fn tsa_eku_mixed() {
    let output = run_fixture("tsa-eku-mixed.exe", TRUSTED);
    assert_eq!(output.exit_code, 1);
    let error = &output.json["results"][0]["error"];
    assert_eq!(error["code"], "invalid_eku");
    assert_eq!(error["stage"], "timestamp");
    assert_eq!(error["message"], EXCLUSIVE_MESSAGE);
    assert_eq!(error["details"]["reason"], "tsa_eku_not_exclusive");
}

#[test]
fn tsa_eku_missing() {
    let output = run_fixture("tsa-eku-missing.exe", TRUSTED);
    assert_eq!(output.exit_code, 1);
    let error = &output.json["results"][0]["error"];
    assert_eq!(error["code"], "invalid_eku");
    assert_eq!(error["stage"], "timestamp");
    assert_eq!(error["details"]["reason"], "tsa_eku_missing");
    // TSA-009: no extKeyUsage, so no certificate is reported.
    assert!(error["details"].get("certificate").is_none());
}

#[test]
fn tsa_key_usage() {
    let output = run_fixture("tsa-key-usage.exe", TRUSTED);
    assert_eq!(output.exit_code, 1);
    let error = &output.json["results"][0]["error"];
    assert_eq!(error["code"], "invalid_key_usage");
    assert_eq!(error["stage"], "certificate");
}

#[test]
fn tsa_substitution() {
    let output = run_fixture("tsa-substitution.exe", TRUSTED);
    assert_eq!(output.exit_code, 1);
    let error = &output.json["results"][0]["error"];
    assert_eq!(error["code"], "timestamp_imprint_mismatch");
    assert_eq!(error["stage"], "timestamp");
}

#[test]
fn tsa_counter_substitution() {
    let output = run_fixture("tsa-counter-substitution.exe", TRUSTED);
    assert_eq!(output.exit_code, 1);
    let error = &output.json["results"][0]["error"];
    assert_eq!(error["code"], "content_digest_mismatch");
    assert_eq!(error["stage"], "cms");
}

#[test]
fn tsa_signing_time() {
    let output = run_fixture("tsa-signing-time.exe", TRUSTED);
    assert_eq!(output.exit_code, 1);
    let error = &output.json["results"][0]["error"];
    assert_eq!(error["code"], "invalid_timestamp");
    assert_eq!(error["stage"], "timestamp");
}

/// TSA-003: by default an extKeyUsage holding only timeStamping verifies
/// although it is not critical, and the result says the critical bit was
/// not required (POLICY-005).
#[test]
fn tsa_counter_eku_noncritical() {
    let output = run_fixture("tsa-counter-eku-noncritical.exe", TRUSTED);
    expect_success(&output);
    let result = &output.json["results"][0];
    assert_eq!(result["policy"]["require_critical_tsa_eku"], false);
    let ts = &result["signatures"][0]["timestamp"];
    assert_eq!(ts["kind"], "pkcs9_countersignature");
    assert_eq!(output.json["results"][0]["policy"]["revocation"], "crl");
}

/// TSA-003 under the critical-TSA-EKU policy: the same certificate fails
/// because its EKU is not critical, and the error names why (TSA-009).
#[test]
fn tsa_strict_counter_eku_noncritical() {
    let output = run_fixture("tsa-counter-eku-noncritical.exe", &strict());
    assert_eq!(output.exit_code, 1);
    let error = &output.json["results"][0]["error"];
    assert_eq!(error["code"], "invalid_eku");
    assert_eq!(error["stage"], "timestamp");
    assert_eq!(error["message"], CRITICAL_MESSAGE);
    assert_eq!(error["details"]["reason"], "tsa_eku_not_critical");
}

/// TSA-003: a non-critical extKeyUsage that also holds codeSigning still
/// fails by default, on exclusivity.
#[test]
fn tsa_counter_eku_mixed_noncritical() {
    let output = run_fixture("tsa-counter-eku-mixed-noncritical.exe", TRUSTED);
    assert_eq!(output.exit_code, 1);
    let error = &output.json["results"][0]["error"];
    assert_eq!(error["code"], "invalid_eku");
    assert_eq!(error["stage"], "timestamp");
    assert_eq!(error["message"], EXCLUSIVE_MESSAGE);
    assert_eq!(error["details"]["reason"], "tsa_eku_not_exclusive");
}

/// TSA-009: exclusivity is judged first, so under the critical-TSA-EKU
/// policy an extKeyUsage that is neither critical nor exclusive reports
/// `tsa_eku_not_exclusive`.
#[test]
fn tsa_strict_counter_eku_mixed_noncritical() {
    let output = run_fixture("tsa-counter-eku-mixed-noncritical.exe", &strict());
    assert_eq!(output.exit_code, 1);
    let error = &output.json["results"][0]["error"];
    assert_eq!(error["code"], "invalid_eku");
    assert_eq!(error["stage"], "timestamp");
    assert_eq!(error["message"], EXCLUSIVE_MESSAGE);
    assert_eq!(error["details"]["reason"], "tsa_eku_not_exclusive");
}

#[test]
fn tsa_counter_eku_mixed() {
    let output = run_fixture("tsa-counter-eku-mixed.exe", TRUSTED);
    assert_eq!(output.exit_code, 1);
    let error = &output.json["results"][0]["error"];
    assert_eq!(error["code"], "invalid_eku");
    assert_eq!(error["stage"], "timestamp");
    assert_eq!(error["message"], EXCLUSIVE_MESSAGE);
    assert_eq!(error["details"]["reason"], "tsa_eku_not_exclusive");
}

#[test]
fn tsa_counter_eku_missing() {
    let output = run_fixture("tsa-counter-eku-missing.exe", TRUSTED);
    assert_eq!(output.exit_code, 1);
    let error = &output.json["results"][0]["error"];
    assert_eq!(error["code"], "invalid_eku");
    assert_eq!(error["stage"], "timestamp");
    assert_eq!(error["details"]["reason"], "tsa_eku_missing");
    // TSA-009: no extKeyUsage, so no certificate is reported.
    assert!(error["details"].get("certificate").is_none());
}

#[test]
fn tsa_counter_key_usage() {
    let output = run_fixture("tsa-counter-key-usage.exe", TRUSTED);
    assert_eq!(output.exit_code, 1);
    let error = &output.json["results"][0]["error"];
    assert_eq!(error["code"], "invalid_key_usage");
    assert_eq!(error["stage"], "certificate");
}

#[test]
fn tsa_good() {
    let output = run_fixture("tsa-good.exe", TRUSTED);
    expect_success(&output);
    assert_eq!(
        output.json["results"][0]["policy"]["require_critical_tsa_eku"],
        false
    );
    let ts = &output.json["results"][0]["signatures"][0]["timestamp"];
    assert_eq!(ts["signing_time"], 1800000000u64);
    assert_eq!(ts["kind"], "rfc3161");
    assert_eq!(output.json["results"][0]["policy"]["revocation"], "crl");
}

#[test]
fn tsa_good_optional() {
    let output = run_fixture("tsa-good-optional.exe", TRUSTED);
    expect_success(&output);
    let ts = &output.json["results"][0]["signatures"][0]["timestamp"];
    assert_eq!(ts["signing_time"], 1800000000u64);
    assert_eq!(ts["kind"], "rfc3161");
    assert_eq!(output.json["results"][0]["policy"]["revocation"], "crl");
}

#[test]
fn tsa_good_counter() {
    let output = run_fixture("tsa-good-counter.exe", TRUSTED);
    expect_success(&output);
    assert_eq!(
        output.json["results"][0]["policy"]["require_critical_tsa_eku"],
        false
    );
    let ts = &output.json["results"][0]["signatures"][0]["timestamp"];
    assert_eq!(ts["signing_time"], 1800000000u64);
    assert_eq!(ts["kind"], "pkcs9_countersignature");
    assert_eq!(output.json["results"][0]["policy"]["revocation"], "crl");
}

/// TSA-003 under the critical-TSA-EKU policy: a critical extKeyUsage holding
/// only timeStamping still verifies, and the result says the critical bit was
/// required (POLICY-005).
#[test]
fn tsa_strict_good() {
    let output = run_fixture("tsa-good.exe", &strict());
    expect_success(&output);
    let result = &output.json["results"][0];
    assert_eq!(result["policy"]["require_critical_tsa_eku"], true);
    let ts = &result["signatures"][0]["timestamp"];
    assert_eq!(ts["kind"], "rfc3161");
    assert_eq!(output.json["results"][0]["policy"]["revocation"], "crl");
}

/// TSA-003 under the critical-TSA-EKU policy: a critical extKeyUsage holding
/// only timeStamping still verifies, and the result says the critical bit was
/// required (POLICY-005).
#[test]
fn tsa_strict_good_counter() {
    let output = run_fixture("tsa-good-counter.exe", &strict());
    expect_success(&output);
    let result = &output.json["results"][0];
    assert_eq!(result["policy"]["require_critical_tsa_eku"], true);
    let ts = &result["signatures"][0]["timestamp"];
    assert_eq!(ts["kind"], "pkcs9_countersignature");
    assert_eq!(output.json["results"][0]["policy"]["revocation"], "crl");
}

/// CMS-016 (INSPECT-T004): a messageImprint hashAlgorithm OID is read as a DER
/// OID. `2a 80 01` is none (const-oid read it as 1.2.1): `invalid_timestamp`.
#[test]
fn tsa_imprint_algorithm_oid_non_minimal() {
    let output = run_fixture("tsa-imprint-oid-non-minimal.exe", TRUSTED);
    assert_eq!(output.exit_code, 1);
    let error = &output.json["results"][0]["error"];
    assert_eq!(error["code"], "invalid_timestamp");
    assert_eq!(error["stage"], "timestamp");
    // The token fails on its OID, not on another part of the TSTInfo.
    assert_eq!(error["detail"], "malformed OID");
}

/// CMS-016 (INSPECT-T004): `2a 03` is the valid OID 1.2.3, which names no
/// digest: the token is rejected for that (it was `invalid_timestamp` for a
/// malformed OID), as `2a 80 01`, before, was.
#[test]
fn tsa_imprint_algorithm_oid_short() {
    let output = run_fixture("tsa-imprint-oid-short.exe", TRUSTED);
    assert_eq!(output.exit_code, 1);
    let error = &output.json["results"][0]["error"];
    assert_eq!(error["code"], "unsupported_algorithm");
    assert_eq!(error["details"]["oid"], "1.2.3");
}

/// ALG-001: a timestamp's SHA-1 digest (an RFC 3161 token's messageImprint,
/// its signer's digest, a PKCS#9 countersignature's signer's) is refused as
/// every other SHA-1 digest the opt-in allows, `weak_algorithm`, at
/// `timestamp`, and verifies with `--allow-sha1`.
#[test]
fn a_sha1_timestamp_digest_is_weak_without_the_opt_in() {
    for (file, kind) in [
        ("alg-sha1-timestamp-imprint.exe", "rfc3161"),
        ("alg-sha1-timestamp-token-signer.exe", "rfc3161"),
        (
            "alg-sha1-countersignature-signer.exe",
            "pkcs9_countersignature",
        ),
    ] {
        let output = run_fixture(file, TRUSTED);
        assert_eq!(output.exit_code, 1, "{file}");
        let error = &output.json["results"][0]["error"];
        assert_eq!(error["code"], "weak_algorithm", "{file}: {error}");
        assert_eq!(error["stage"], "timestamp", "{file}: {error}");
        let output = run_fixture(file, ALLOW_SHA1_TRUSTED);
        expect_success(&output);
        let signature = &output.json["results"][0]["signatures"][0];
        assert_eq!(signature["digest_algorithm"], "sha256", "{file}");
        let timestamp = &signature["timestamp"];
        assert_eq!(timestamp["kind"], kind, "{file}");
        assert_eq!(timestamp["signing_time"], 1800000000u64, "{file}");
    }
}

/// ALG-001: only a digest that is used is judged. A token whose
/// digestAlgorithms lists SHA-1 beside SHA-256, the digest of its
/// messageImprint and of its signer, verifies without `--allow-sha1`.
#[test]
fn a_sha1_digest_a_timestamp_token_only_lists_needs_no_opt_in() {
    let output = run_fixture("alg-sha1-listed-by-timestamp-token.exe", TRUSTED);
    expect_success(&output);
    let timestamp = &output.json["results"][0]["signatures"][0]["timestamp"];
    assert_eq!(timestamp["kind"], "rfc3161");
    assert_eq!(timestamp["signing_time"], 1800000000u64);
}

/// TSA-011: a token's signer signs a signing certificate that names it first,
/// in an Authenticode and an RDP signature, trusted or not.
#[test]
fn a_token_names_its_signer_in_a_signing_certificate() {
    for file in [
        "good-rfc3161-signing-certificate.exe",
        "good-rfc3161-signing-certificate-both.exe",
        "good-rfc3161-signing-certificate-later-id.exe",
    ] {
        expect_success(&run_fixture(file, TRUSTED));
    }
    let missing = "has no signingCertificate or signingCertificateV2";
    let other = "does not name the TSA certificate first";
    let integrity_only = ["verify", "--integrity-only", "--time", "1800000000"];
    for (file, detail) in [
        ("bad-rfc3161-signing-certificate-missing.exe", missing),
        ("bad-rdp-rfc3161-signing-certificate-missing.rdp", missing),
        ("bad-rfc3161-signing-certificate-hash.exe", other),
        ("bad-rfc3161-signing-certificate-v2-hash.exe", other),
        ("bad-rfc3161-signing-certificate-second.exe", other),
        ("bad-rfc3161-signing-certificate-serial.exe", other),
        ("bad-rfc3161-signing-certificate-both-disagree.exe", other),
        (
            "bad-rfc3161-signing-certificate-malformed-later-id.exe",
            "signingCertificateV2 is malformed",
        ),
    ] {
        for args in [TRUSTED, &integrity_only[..]] {
            let output = run_fixture(file, args);
            assert_eq!(output.exit_code, 1, "{file}");
            let error = &output.json["results"][0]["error"];
            assert_eq!(error["code"], "invalid_timestamp", "{file}");
            assert_eq!(error["stage"], "timestamp", "{file}");
            let text = error["detail"].as_str().unwrap();
            assert!(text.contains(detail), "{file}: {text}");
        }
    }
}
