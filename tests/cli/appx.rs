use super::support::*;
use rssig_engine::domain::PolicyTrust;

/// The subject of the first signature's signer, decoded, as the library gives
/// it for the fixture under the command's `arguments`: the command's JSON
/// prints the subject's text alone.
fn signer_subject(file: &str, arguments: &[&str]) -> rssig_engine::domain::DistinguishedName {
    let verification = verify_library_as(file, arguments).unwrap();
    let signature = verification.signatures()[0].result().unwrap();
    signature.signer().subject()
}

fn expect_appx(output: &Output) {
    expect_success(output);
    assert_eq!(output.success().format.as_str(), "appx_authenticode");
    assert_eq!(
        output.success().appx.as_ref().unwrap().kind,
        rssig_engine::domain::AppxKind::Package
    );
    assert!(
        output
            .success()
            .appx
            .as_ref()
            .unwrap()
            .bundle_packages
            .is_none()
    );
    let value = &output.json["results"][0];
    assert!(value.get("appx").is_some());
    assert!(value.get("rdp").is_none());
    let signatures = &output.success().signatures;
    for s in signatures.iter().filter(|s| s.verified) {
        // A verified signature's digest is the file's: one value.
        let digests = s.digests.as_ref().unwrap();
        assert!(digests.package.is_some());
        assert!(digests.image.is_none() && digests.script.is_none());
    }
}

#[test]
fn appx_trusted() {
    let output = run_fixture(
        "good.msix",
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
    expect_appx(&output);
}

#[test]
fn appx_appx_extension() {
    let output = run_fixture(
        "good.appx",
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
    expect_appx(&output);
}

#[test]
fn appx_misnamed() {
    let output = run_fixture(
        "appx-misnamed.bin",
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
    expect_appx(&output);
}

#[test]
fn appx_integrity() {
    let output = run_fixture(
        "good.msix",
        &["verify", "--integrity-only", "--time", "1800000000"],
    );
    expect_appx(&output);
}

#[test]
fn appx_no_revocation() {
    let output = run_fixture(
        "good.msix",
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
    expect_appx(&output);
}

#[test]
fn appx_zip64() {
    let output = run_fixture(
        "good-appx-zip64.msix",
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
    expect_appx(&output);
}

#[test]
fn appx_descriptor() {
    let output = run_fixture(
        "good-appx-descriptor.msix",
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
    expect_appx(&output);
}

#[test]
fn appx_deflate() {
    let output = run_fixture(
        "good-appx-deflate.msix",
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
    expect_appx(&output);
}

#[test]
fn appx_multi() {
    let output = run_fixture(
        "good-appx-multi.msix",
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
    expect_appx(&output);
}

#[test]
fn appx_empty() {
    let output = run_fixture(
        "good-appx-empty.msix",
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
    expect_appx(&output);
}

#[test]
fn appx_nested() {
    let output = run_fixture(
        "good-appx-nested.msix",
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
    expect_appx(&output);
}

#[test]
fn appx_catalog() {
    let output = run_fixture(
        "good-appx-catalog.msix",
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
    expect_appx(&output);
}

#[test]
fn appx_rfc3161() {
    let output = run_fixture(
        "good-appx-rfc3161.msix",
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
    expect_appx(&output);
}

#[test]
fn appx_expired_with_rfc3161() {
    let output = run_fixture(
        "good-appx-rfc3161.msix",
        &[
            "verify",
            "--no-system-roots",
            "--roots",
            "fixtures/root.der",
            "--no-revocation",
            "--time",
            "1800020000",
        ],
    );
    expect_appx(&output);
}

#[test]
fn appx_countersignature() {
    let output = run_fixture(
        "good-appx-countersignature.msix",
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
    expect_appx(&output);
}

#[test]
fn appx_expired_with_countersignature() {
    let output = run_fixture(
        "good-appx-countersignature.msix",
        &[
            "verify",
            "--no-system-roots",
            "--roots",
            "fixtures/root.der",
            "--no-revocation",
            "--time",
            "1800020000",
        ],
    );
    expect_appx(&output);
}

#[test]
fn appx_sha384() {
    let output = run_fixture(
        "good-appx-sha384.msix",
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
    expect_appx(&output);
}

#[test]
fn appx_sha512() {
    let output = run_fixture(
        "good-appx-sha512.msix",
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
    expect_appx(&output);
}

#[test]
fn appx_digest_axpc() {
    let output = run_fixture(
        "bad-appx-digest-AXPC.msix",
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
    expect_failure(
        &output,
        1,
        "appx_digest_mismatch",
        "MSIX/AppX package digest mismatch",
        Some("package_digest"),
        None,
    );
}

#[test]
fn appx_digest_axcd() {
    let output = run_fixture(
        "bad-appx-digest-AXCD.msix",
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
    expect_failure(
        &output,
        1,
        "appx_digest_mismatch",
        "MSIX/AppX package digest mismatch",
        Some("package_digest"),
        None,
    );
}

#[test]
fn appx_digest_axct() {
    let output = run_fixture(
        "bad-appx-digest-AXCT.msix",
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
    expect_failure(
        &output,
        1,
        "appx_digest_mismatch",
        "MSIX/AppX package digest mismatch",
        Some("package_digest"),
        None,
    );
}

#[test]
fn appx_digest_axbm() {
    let output = run_fixture(
        "bad-appx-digest-AXBM.msix",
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
    expect_failure(
        &output,
        1,
        "appx_digest_mismatch",
        "MSIX/AppX package digest mismatch",
        Some("package_digest"),
        None,
    );
}

#[test]
fn appx_payload() {
    let output = run_fixture(
        "bad-appx-payload.msix",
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
    expect_failure(
        &output,
        1,
        "appx_digest_mismatch",
        "MSIX/AppX package digest mismatch",
        Some("package_digest"),
        None,
    );
}

#[test]
fn appx_block_hash() {
    let output = run_fixture(
        "bad-appx-block-hash.msix",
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
    expect_failure(
        &output,
        1,
        "block_hash_mismatch",
        "Block-map hash mismatch",
        Some("block_map"),
        None,
    );
}

#[test]
fn appx_block_missing() {
    let output = run_fixture(
        "bad-appx-block-missing.msix",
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
    expect_failure(
        &output,
        1,
        "invalid_appx",
        "Invalid MSIX/AppX package",
        Some("block_map"),
        None,
    );
}

#[test]
fn appx_block_extra() {
    let output = run_fixture(
        "bad-appx-block-extra.msix",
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
    expect_failure(
        &output,
        1,
        "invalid_appx",
        "Invalid MSIX/AppX package",
        Some("block_map"),
        None,
    );
}

#[test]
fn appx_lfh() {
    let output = run_fixture(
        "bad-appx-lfh.msix",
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
    expect_failure(
        &output,
        1,
        "invalid_appx",
        "Invalid MSIX/AppX package",
        Some("block_map"),
        None,
    );
}

#[test]
fn appx_dtd() {
    let output = run_fixture(
        "bad-appx-dtd.msix",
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
    expect_failure(
        &output,
        1,
        "invalid_appx",
        "Invalid MSIX/AppX package",
        Some("block_map"),
        None,
    );
}

#[test]
fn appx_namespace() {
    let output = run_fixture(
        "bad-appx-namespace.msix",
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
    expect_failure(
        &output,
        1,
        "invalid_appx",
        "Invalid MSIX/AppX package",
        Some("block_map"),
        None,
    );
}

#[test]
fn appx_block_algorithm() {
    let output = run_fixture(
        "bad-appx-block-algorithm.msix",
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
    expect_failure(
        &output,
        1,
        "unsupported_algorithm",
        "Unsupported algorithm",
        Some("block_map"),
        None,
    );
}

/// A Windows 10 package manifest's Publisher names every attribute keyword of
/// the bundle schema's Identity Publisher pattern (`S`, `T`, `E`, `G`, `I`,
/// `POBox`, `Phone`, `X21Address` and `OID.` among them), and each maps to the
/// OID the signer's subject carries it under.
#[test]
fn appx_publisher_keywords() {
    let output = run_fixture("good-appx-publisher-keywords.msix", PINNED);
    expect_appx(&output);
    let success = output.success();
    let publisher = &success.appx.as_ref().unwrap().identity.publisher;
    assert!(publisher.starts_with("OID.2.5.4.97=VATCC-1234, DC=invalid, E="));
    assert!(publisher.contains(", Phone=555 0100, POBox=rssig box, "));
    assert!(publisher.ends_with(
        ", S=rssig state, L=rssig locality, C=CC, SERIALNUMBER=1234, CN=rssig keyword publisher"
    ));
    let subject = signer_subject("good-appx-publisher-keywords.msix", PINNED);
    let oids: Vec<_> = subject
        .rdns
        .iter()
        .flatten()
        .map(|a| a.oid.as_str())
        .collect();
    for oid in [
        "2.5.4.8",
        "2.5.4.12",
        "2.5.4.18",
        "2.5.4.20",
        "2.5.4.24",
        "2.5.4.42",
        "2.5.4.43",
        "1.2.840.113549.1.9.1",
        "2.5.4.97",
    ] {
        assert!(oids.contains(&oid), "signer subject lacks {oid}");
    }
}

/// As `appx_publisher_keywords`, but the Publisher's `T` names another title
/// than the signer's: a newly read keyword is compared, not skipped.
#[test]
fn appx_publisher_keyword_mismatch() {
    let output = run_fixture(
        "bad-appx-publisher-keyword-mismatch.msix",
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
    expect_failure(
        &output,
        1,
        "appx_publisher_mismatch",
        "Package publisher mismatch",
        Some("appx"),
        None,
    );
    let details = &output.json["results"][0]["error"]["details"];
    assert!(
        details["publisher"]
            .as_str()
            .unwrap()
            .contains(", T=rssig other title, ")
    );
}

/// A Windows 8 (2010) manifest's Publisher spells the attributes only the
/// bundle schema names by keyword as `OID.<oid>`, and verifies.
#[test]
fn appx_publisher_keywords_2010() {
    let output = run_fixture(
        "good-appx-publisher-keywords-2010.msix",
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
    expect_appx(&output);
    let publisher = &output.success().appx.as_ref().unwrap().identity.publisher;
    assert!(publisher.contains(", OID.2.5.4.20=555 0100, "));
}

/// As `appx_publisher_keywords_2010`, but `Phone` is spelled by the bundle
/// schema's keyword, which the Windows 8 schema lacks: the manifest fails to
/// parse, before any comparison.
#[test]
fn appx_publisher_keyword_2010_phone() {
    let output = run_fixture(
        "bad-appx-publisher-keyword-2010-phone.msix",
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
    expect_failure(
        &output,
        1,
        "invalid_appx",
        "Invalid MSIX/AppX package",
        Some("appx"),
        None,
    );
    assert_eq!(
        output.json["results"][0]["error"]["causes"],
        serde_json::json!([
            "unsupported manifest publisher DN",
            "Publisher keyword outside the Windows 8 package schema"
        ])
    );
}

/// As `appx_publisher_keyword_2010_phone`, with `PostalCode`: a keyword only
/// the bundle schema has fails in a Windows 8 manifest.
#[test]
fn appx_publisher_keyword_2010_postalcode() {
    let output = run_fixture(
        "bad-appx-publisher-keyword-2010-postalcode.msix",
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
    expect_failure(
        &output,
        1,
        "invalid_appx",
        "Invalid MSIX/AppX package",
        Some("appx"),
        None,
    );
    assert_eq!(
        output.json["results"][0]["error"]["causes"],
        serde_json::json!([
            "unsupported manifest publisher DN",
            "Publisher keyword outside the Windows 8 package schema"
        ])
    );
}

/// An empty Publisher value (`T=`) fails to parse:
/// Microsoft's pattern gives every value at least one character.
#[test]
fn appx_publisher_keyword_empty() {
    let output = run_fixture(
        "bad-appx-publisher-keyword-empty.msix",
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
    expect_failure(
        &output,
        1,
        "invalid_appx",
        "Invalid MSIX/AppX package",
        Some("appx"),
        None,
    );
    assert_eq!(
        output.json["results"][0]["error"]["causes"],
        serde_json::json!(["unsupported manifest publisher DN", "empty Publisher value"])
    );
}

/// A Publisher value ending in an unfinished RFC 4514 escape fails to parse:
/// Windows' grammar has no backslash escapes, and rssig refuses a backslash
/// anywhere, so the escape is never dropped to match the signer's CN.
#[test]
fn appx_publisher_trailing_escape() {
    let output = run_fixture(
        "bad-appx-publisher-trailing-escape.msix",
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
    expect_failure(
        &output,
        1,
        "invalid_appx",
        "Invalid MSIX/AppX package",
        Some("appx"),
        None,
    );
    assert_eq!(
        output.json["results"][0]["error"]["causes"],
        serde_json::json!([
            "unsupported manifest publisher DN",
            "backslash in a Publisher value"
        ])
    );
}

/// A Publisher keyword's value in RFC 4514 hex DER fails to parse, though it
/// decodes to the signer's CN: Microsoft's pattern excludes `#`.
#[test]
fn appx_publisher_hex() {
    let output = run_fixture(
        "bad-appx-publisher-hex.msix",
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
    expect_failure(
        &output,
        1,
        "invalid_appx",
        "Invalid MSIX/AppX package",
        Some("appx"),
        None,
    );
    assert_eq!(
        output.json["results"][0]["error"]["causes"],
        serde_json::json!([
            "unsupported manifest publisher DN",
            "`#` at the start of an unquoted Publisher value"
        ])
    );
}

/// `OID.` cannot name an OID that has a keyword: `OID.2.5.4.3` is not read as
/// the CN.
#[test]
fn appx_publisher_oid_keyword() {
    let output = run_fixture(
        "bad-appx-publisher-oid-keyword.msix",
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
    expect_failure(
        &output,
        1,
        "invalid_appx",
        "Invalid MSIX/AppX package",
        Some("appx"),
        None,
    );
    assert_eq!(
        output.json["results"][0]["error"]["causes"],
        serde_json::json!([
            "unsupported manifest publisher DN",
            "Publisher OID that has a keyword"
        ])
    );
}

const PINNED: &[&str] = &[
    "verify",
    "--no-system-roots",
    "--roots",
    "fixtures/root.der",
    "--crl",
    "fixtures/good.crl",
    "--time",
    "1800000000",
];

/// The causes of a Publisher that fails to parse.
fn publisher_causes(output: &Output, cause: &str) {
    expect_failure(
        output,
        1,
        "invalid_appx",
        "Invalid MSIX/AppX package",
        Some("appx"),
        None,
    );
    assert_eq!(
        output.json["results"][0]["error"]["causes"],
        serde_json::json!(["unsupported manifest publisher DN", cause])
    );
}

/// A Publisher written as Windows and relic write one, its RDNs joined by a
/// comma and a space, verifies against a signer with the attributes of
/// relic's sample package.
#[test]
fn appx_publisher_relic() {
    let output = run_fixture("good-appx-publisher-relic.msix", PINNED);
    expect_appx(&output);
    let success = output.success();
    assert_eq!(
        success.appx.as_ref().unwrap().identity.publisher,
        "PostalCode=12345, T=rssig title, OU=rssig unit, O=rssig organization, \
         STREET=rssig street, S=rssig state, L=rssig locality, C=CC, \
         SERIALNUMBER=1234, CN=rssig relic publisher"
    );
    let subject = signer_subject("good-appx-publisher-relic.msix", PINNED);
    assert_eq!(subject.rdns.len(), 10);
}

/// Quoted values, with `""` for a quote and a comma and a space or edge
/// spaces inside, read as the signer's values.
#[test]
fn appx_publisher_quoted() {
    let output = run_fixture("good-appx-publisher-quoted.msix", PINNED);
    expect_appx(&output);
    let success = output.success();
    assert_eq!(
        success.appx.as_ref().unwrap().identity.publisher,
        r#"CN="rssig ""quoted"" publisher", OU=" rssig unit ", O="rssig, Inc.""#
    );
    let subject = signer_subject("good-appx-publisher-quoted.msix", PINNED);
    let values: Vec<_> = subject
        .rdns
        .iter()
        .flatten()
        .map(|a| a.value.as_deref().unwrap())
        .collect();
    assert_eq!(
        values,
        ["rssig, Inc.", " rssig unit ", "rssig \"quoted\" publisher"]
    );
}

/// A quoted value is compared, not skipped: `rssig, Ltd.` against the
/// signer's `rssig, Inc.`.
#[test]
fn appx_publisher_quoted_mismatch() {
    let output = run_fixture("bad-appx-publisher-quoted-mismatch.msix", PINNED);
    expect_failure(
        &output,
        1,
        "appx_publisher_mismatch",
        "Package publisher mismatch",
        Some("appx"),
        None,
    );
}

/// RDNs joined by a bare comma fail to parse, though every attribute matches
/// the signer.
#[test]
fn appx_publisher_bare_comma() {
    let output = run_fixture("bad-appx-publisher-bare-comma.msix", PINNED);
    publisher_causes(
        &output,
        "Publisher RDNs not separated by a comma and a space",
    );
}

/// RFC 4514 backslash escapes fail to parse, though they spell the signer's
/// subject.
#[test]
fn appx_publisher_escape() {
    let output = run_fixture("bad-appx-publisher-escape.msix", PINNED);
    publisher_causes(&output, "backslash in a Publisher value");
}

/// A multi-valued RDN fails to parse, though the signer's subject is that
/// RDN.
#[test]
fn appx_publisher_multivalued() {
    let output = run_fixture("bad-appx-publisher-multivalued.msix", PINNED);
    publisher_causes(&output, "multi-valued Publisher RDN");
}

/// A lowercase key is not a keyword: `cn=` fails to parse.
#[test]
fn appx_publisher_lowercase() {
    let output = run_fixture("bad-appx-publisher-lowercase.msix", PINNED);
    publisher_causes(&output, "Publisher key outside the schema's keywords");
}

/// An `OID.` arc the OID type encodes but cannot read back fails to parse,
/// instead of panicking when the key is printed or compared.
#[test]
fn appx_publisher_oid_overflow() {
    let output = run_fixture("bad-appx-publisher-oid-overflow.msix", PINNED);
    publisher_causes(&output, "malformed OID in a Publisher key");
}

/// A bundle manifest's Publisher names every keyword of the bundle schema,
/// `POBox`, `Phone` and `X21Address` included, as its package's does under the
/// same signer.
#[test]
fn appxbundle_publisher_keywords() {
    let output = run_fixture(
        "good-appxbundle-publisher-keywords.msixbundle",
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
    expect_success(&output);
    let appx = output.success().appx.as_ref().unwrap();
    assert_eq!(appx.kind, rssig_engine::domain::AppxKind::Bundle);
    assert!(
        appx.identity
            .publisher
            .contains(", Phone=555 0100, POBox=rssig box, ")
    );
}

/// As `appxbundle_publisher_keywords`, but the bundle Publisher's `T` names
/// another title than the signer's.
#[test]
fn appxbundle_publisher_keyword_mismatch() {
    let output = run_fixture(
        "bad-appxbundle-publisher-keyword-mismatch.msixbundle",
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
    expect_failure(
        &output,
        1,
        "appx_publisher_mismatch",
        "Package publisher mismatch",
        Some("appx"),
        None,
    );
    // The bundle's own Publisher, by its keywords, is the one compared.
    let publisher = output.json["results"][0]["error"]["details"]["publisher"]
        .as_str()
        .unwrap();
    assert!(publisher.contains(", T=rssig other title, "));
    assert!(publisher.contains(", Phone=555 0100, "));
}

#[test]
fn appx_publisher() {
    let output = run_fixture(
        "bad-appx-publisher.msix",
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
    expect_failure(
        &output,
        1,
        "appx_publisher_mismatch",
        "Package publisher mismatch",
        Some("appx"),
        None,
    );
}

#[test]
fn appx_content_types() {
    let output = run_fixture(
        "bad-appx-content-types.msix",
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
    expect_failure(
        &output,
        1,
        "invalid_appx",
        "Invalid MSIX/AppX package",
        Some("appx"),
        None,
    );
}

#[test]
fn appx_pkcx() {
    let output = run_fixture(
        "bad-appx-pkcx.msix",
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
    expect_failure(
        &output,
        1,
        "invalid_appx",
        "Invalid MSIX/AppX package",
        Some("appx"),
        None,
    );
}

#[test]
fn appx_signature_order() {
    let output = run_fixture(
        "bad-appx-signature-order.msix",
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
    expect_failure(
        &output,
        1,
        "invalid_appx",
        "Invalid MSIX/AppX package",
        Some("appx"),
        None,
    );
}

#[test]
fn appx_duplicate() {
    let output = run_fixture(
        "bad-appx-duplicate.msix",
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
    expect_failure(
        &output,
        1,
        "invalid_appx",
        "Invalid MSIX/AppX package",
        Some("appx"),
        None,
    );
}

#[test]
fn appx_path() {
    let output = run_fixture(
        "bad-appx-path.msix",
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
    expect_failure(
        &output,
        1,
        "invalid_appx",
        "Invalid MSIX/AppX package",
        Some("appx"),
        None,
    );
}

#[test]
fn appx_trailing() {
    let output = run_fixture(
        "bad-appx-trailing.msix",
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
    expect_failure(
        &output,
        1,
        "invalid_appx",
        "Invalid MSIX/AppX package",
        Some("appx"),
        None,
    );
}

#[test]
fn appx_truncated() {
    let output = run_fixture(
        "bad-appx-truncated.msix",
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
    expect_failure(
        &output,
        1,
        "invalid_appx",
        "Invalid MSIX/AppX package",
        Some("appx"),
        None,
    );
}

#[test]
fn appx_bundle_mixed_manifests() {
    let output = run_fixture(
        "bad-appx-bundle.msix",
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
    expect_failure(
        &output,
        1,
        "invalid_appx",
        "Invalid MSIX/AppX package",
        Some("appx"),
        None,
    );
}

#[test]
fn appx_bundle_trusted() {
    let output = run_fixture(
        "good.appxbundle",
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
    expect_success(&output);
    assert_eq!(output.success().format.as_str(), "appx_authenticode");
    let appx = output.success().appx.as_ref().unwrap();
    assert!(matches!(&appx.kind, rssig_engine::domain::AppxKind::Bundle));
    assert_eq!(appx.identity.name, "rssig.test");
    assert_eq!(appx.block_map.files_verified, 1);
    let packages = appx.bundle_packages.as_ref().unwrap();
    assert_eq!(packages.len(), 1);
    assert_eq!(packages[0].file_name, "neutral.appx");
    assert_eq!(packages[0].package_type.as_str(), "application");
    assert_eq!(
        packages[0].architecture,
        Some(rssig_engine::domain::AppxArchitecture::Neutral)
    );
    assert_eq!(packages[0].offset, 42);
    assert_eq!(packages[0].size, 2928);
    assert_eq!(output.success().policy.trust, PolicyTrust::Roots);
    assert!(output.success().signatures[0].verified);
    assert_eq!(packages[0].verification.policy.trust, PolicyTrust::Roots);
    assert!(packages[0].verification.signatures[0].verified);
    assert!(matches!(
        &packages[0].verification.appx.as_ref().unwrap().kind,
        rssig_engine::domain::AppxKind::Package
    ));
    assert_eq!(
        packages[0]
            .verification
            .appx
            .as_ref()
            .unwrap()
            .block_map
            .files_verified,
        2
    );
    assert_eq!(
        output.json["results"][0]["appx"]["bundle_packages"][0]["verification"]["format"],
        "appx_authenticode"
    );
}

#[test]
fn appx_cms_trailing() {
    let output = run_fixture(
        "bad-appx-cms-trailing.msix",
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
    expect_failure(
        &output,
        1,
        "malformed_cms",
        "Malformed CMS data",
        Some("cms"),
        None,
    );
}

#[test]
fn appx_cms_signature() {
    let output = run_fixture(
        "bad-appx-cms-signature.msix",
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
    expect_failure(
        &output,
        1,
        "invalid_signature",
        "Invalid signature",
        Some("cms"),
        None,
    );
}

#[test]
fn appx_timestamp_imprint() {
    let output = run_fixture(
        "bad-appx-timestamp-imprint.msix",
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
    expect_failure(
        &output,
        1,
        "timestamp_imprint_mismatch",
        "Timestamp imprint mismatch",
        Some("timestamp"),
        None,
    );
}

#[test]
fn appx_unsigned() {
    let output = run_fixture(
        "unsigned.msix",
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
    expect_failure(
        &output,
        1,
        "unsigned",
        "Missing embedded signature",
        Some("appx"),
        None,
    );
}

#[test]
fn appx_appx_jsign_input() {
    let output = run_fixture(
        "appx-jsign-input.msix",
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
    expect_failure(
        &output,
        1,
        "unsigned",
        "Missing embedded signature",
        Some("appx"),
        None,
    );
}

#[test]
fn appx_revoked() {
    let output = run_fixture(
        "good.msix",
        &[
            "verify",
            "--no-system-roots",
            "--roots",
            "fixtures/root.der",
            "--crl",
            "fixtures/revoked.crl",
            "--time",
            "1800000000",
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

#[test]
fn appx_untrusted() {
    let output = run_fixture(
        "good.msix",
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
    expect_failure(
        &output,
        1,
        "untrusted_root",
        "Untrusted root certificate",
        Some("certificate_chain"),
        None,
    );
}

#[test]
fn appx_expired() {
    let output = run_fixture(
        "good.msix",
        &[
            "verify",
            "--no-system-roots",
            "--roots",
            "fixtures/root.der",
            "--no-revocation",
            "--time",
            "1800020000",
        ],
    );
    expect_failure(
        &output,
        1,
        "certificate_expired",
        "Certificate expired",
        Some("certificate_chain"),
        None,
    );
}

#[test]
fn appx_independent_jsign() {
    let output = run_fixture("appx-independent-jsign.msix", INTEGRITY);
    expect_appx(&output);
}

#[test]
fn appx_independent_signtool() {
    let output = run_fixture("appx-independent-signtool.msix", INTEGRITY);
    expect_appx(&output);
}

#[test]
fn appx_independent_tampered() {
    let output = run_fixture("bad-appx-independent-payload.msix", INTEGRITY);
    expect_failure(
        &output,
        1,
        "appx_digest_mismatch",
        "MSIX/AppX package digest mismatch",
        Some("package_digest"),
        None,
    );
}

#[test]
fn appx_compressed_size() {
    let output = run_fixture("bad-appx-compressed-size.msix", INTEGRITY);
    expect_failure(
        &output,
        1,
        "invalid_appx",
        "Invalid MSIX/AppX package",
        Some("block_map"),
        None,
    );
}

/// What refuses XML over the limit of APPX-015 and WSH-010.
const TOO_MANY_COMPARISONS: &str = "XML takes too many namespace and attribute comparisons to read";

/// What refuses XML over the limit of APPX-017 and WSH-012.
const TOO_MANY_SLOTS: &str = "XML has too many < and = characters to read";

/// `file` is refused for its XML with `message`, trusted and with integrity only,
/// under either signature policy, and nothing of it is reported.
fn refused_for_its_xml(file: &str, message: &str) {
    refused_with(file, "appx", message);
}

/// As [`refused_for_its_xml`], at `stage`.
fn refused_with(file: &str, stage: &str, message: &str) {
    for mode in [TRUSTED, INTEGRITY] {
        for policy in ["all", "any"] {
            let out = run_fixture(file, &[mode, &["--signatures", policy]].concat());
            expect_failure(
                &out,
                1,
                "invalid_appx",
                "Invalid MSIX/AppX package",
                Some(stage),
                None,
            );
            let result = &out.json["results"][0];
            assert_eq!(result["error"]["message"], message);
            assert!(result.get("signatures").is_none());
        }
    }
}

/// APPX-015: an element of the most attributes the limit allows is read, and
/// one of one more is not.
#[test]
fn appx_015_the_attributes_of_an_element_are_limited() {
    for mode in [TRUSTED, INTEGRITY] {
        expect_appx(&run_fixture("good-appx-xml-attributes.msix", mode));
    }
    refused_for_its_xml("bad-appx-xml-attributes-over.msix", TOO_MANY_COMPARISONS);
}

/// APPX-015: the namespaces in scope count for each element that declares one.
#[test]
fn appx_015_the_namespaces_above_elements_that_declare_one_are_limited() {
    expect_appx(&run_fixture("good-appx-xml-namespaces.msix", TRUSTED));
    refused_for_its_xml("bad-appx-xml-namespaces-over.msix", TOO_MANY_COMPARISONS);
}

/// APPX-017: a manifest of the most `<` and `=` the limit allows is read, and
/// one of one more is not, though all but its own stand in a comment.
#[test]
fn appx_017_the_less_than_and_equals_signs_of_a_part_are_limited() {
    expect_appx(&run_fixture("good-appx-markup.msix", TRUSTED));
    refused_for_its_xml("bad-appx-markup-over.msix", TOO_MANY_SLOTS);
}

/// APPX-018: a payload of the most DEFLATE blocks its size allows is read, and
/// one of one more is not.
#[test]
fn appx_018_the_deflate_blocks_of_an_entry_are_limited() {
    for mode in [TRUSTED, INTEGRITY] {
        expect_appx(&run_fixture("good-appx-deflate-blocks.msix", mode));
    }
    let message = "ZIP entry has too many DEFLATE blocks for its size: data.bin";
    refused_with("bad-appx-deflate-blocks-over.msix", "block_map", message);
}

/// APPX-015: two attributes of one local name are told apart by the names of
/// their namespaces, so the length of those counts.
#[test]
fn appx_015_the_length_of_namespace_names_counts() {
    expect_appx(&run_fixture("good-appx-xml-long-names.msix", TRUSTED));
    refused_for_its_xml("bad-appx-xml-long-names-over.msix", TOO_MANY_COMPARISONS);
}
