//! `rssig verify --include certificates` and `--include crls` (CLI-014),
//! and the `path` a verified signature and timestamp name
//! their certificates in (CLI-013): what the cases
//! `cli-014-*` and `cli-013-*` pin for one file each, checked
//! here against the octets and against the objects the library's result
//! gives for the same file and arguments. A PEM is read with the
//! `pem-rfc7468` decoder `x509-cert` carries, not with rssig's, and the DER
//! it holds with the library's certificate and CRL objects.
use crate::support::{fixture_sha256, run_fixture, verify_library_as};
use rssig_engine::x509::{Certificate, Crl};
use rssig_engine::{CertificatePath, Verification};
use serde_json::Value;
use std::{collections::BTreeSet, ffi::OsString, path::Path};

const TRUSTED: &[&str] = &[
    "verify",
    "--no-system-roots",
    "--roots",
    "fixtures/root.der",
    "--crl",
    "fixtures/good.crl",
    "--time",
    "1800000000",
];
const INTEGRITY_ONLY: &[&str] = &["verify", "--integrity-only", "--time", "1800000000"];
const CERTIFICATES: &[&str] = &["--include", "certificates"];
const CRLS: &[&str] = &["--include", "crls"];
const BOTH: &[&str] = &["--include", "certificates", "--include", "crls"];

/// A timestamped file, a file under `--signatures any` with entries that
/// failed, a file of 64 signers, a bundle of two members, a bundle whose
/// member another signer signed, and a file whose timestamp token carries a
/// certificate on no path: each is accepted with these arguments.
const ACCEPTED: &[(&str, &[&str])] = &[
    ("tsa-good.exe", &[]),
    (
        "policy-good-primary-untrusted-then-bad-nested.exe",
        &["--signatures", "any"],
    ),
    ("limit-rdp-signers-64.rdp", &[]),
    ("good-appxbundle-multi.msixbundle", &[]),
    (
        "policy-appxbundle-member-signed-by-nested-signer.msixbundle",
        &["--signatures", "any"],
    ),
    ("good-rfc3161-token-unused-certificate.msix", &[]),
];

fn with<'a>(parts: &[&[&'a str]]) -> Vec<&'a str> {
    parts.concat()
}

/// The first file's result of an accepted verification.
fn accepted(input: &str, arguments: &[&str]) -> Value {
    let output = run_fixture(input, arguments);
    assert_eq!(output.exit_code, 0, "{input}: {}", output.json);
    output.json["results"][0].clone()
}

fn list<'a>(value: &'a Value, member: &str) -> &'a [Value] {
    value
        .get(member)
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or_default()
}

fn text<'a>(value: &'a Value, member: &str) -> &'a str {
    value[member]
        .as_str()
        .unwrap_or_else(|| panic!("no text `{member}` in {value}"))
}

/// The DER a PEM of this label holds.
fn der_of(pem: &str, label: &str) -> Vec<u8> {
    let (found, der) = x509_cert::der::pem::decode_vec(pem.as_bytes()).unwrap();
    assert_eq!(found, label);
    der
}

fn sha256(bytes: &[u8]) -> String {
    use sha2::Digest;
    format!("{:x}", sha2::Sha256::digest(bytes))
}

/// Every result a result holds: its own, then each bundle member's.
fn results(result: &Value) -> Vec<&Value> {
    let members = list(&result["appx"], "bundle_packages");
    core::iter::once(result)
        .chain(members.iter().map(|member| &member["verification"]))
        .collect()
}

/// Every result the library's result holds, in the order of [`results`]:
/// its own, then each bundle member's.
fn held_results(verification: &Verification) -> Vec<&Verification> {
    core::iter::once(verification)
        .chain(verification.bundle_members())
        .collect()
}

/// The entries of `result` that verified, in file order.
fn verified(result: &Value) -> impl Iterator<Item = &Value> {
    let signatures = list(result, "signatures").iter();
    signatures.filter(|signature| signature["verified"] == true)
}

/// The certificates of a path, the signer or TSA first; none where no path
/// was required.
fn on_path(path: Option<&CertificatePath>) -> &[Certificate] {
    path.map(CertificatePath::certificates).unwrap_or_default()
}

/// The SHA-256 of each certificate the verified signatures of `held` give:
/// of each in turn the signer, the certificates its SignedData carries, its
/// path, its timestamp's signer and that path. What only a timestamp token
/// carries is not among them.
fn given(held: &Verification) -> Vec<&str> {
    let mut found = Vec::new();
    for signature in held.verified() {
        found.push(signature.signer().sha256());
        let carried = signature.certificates().iter();
        let path = on_path(signature.path());
        found.extend(carried.chain(path).map(Certificate::sha256));
        if let Some(timestamp) = signature.timestamp() {
            found.push(timestamp.signer().sha256());
            let path = on_path(timestamp.path());
            found.extend(path.iter().map(Certificate::sha256));
        }
    }
    found
}

/// The SHA-256 of each certificate the signatures of `verification`, the
/// library's result of what the command answered with `result`, give, and
/// of each certificate an error of a failed entry names, in the order
/// `--include certificates` is documented to meet them. The command names a
/// signer by the SHA-256 its object has.
fn reported<'a>(result: &'a Value, verification: &'a Verification) -> Vec<&'a str> {
    let mut found = Vec::new();
    let (results, held) = (results(result), held_results(verification));
    assert_eq!(results.len(), held.len());
    for (result, held) in results.into_iter().zip(held) {
        let named: Vec<_> = verified(result)
            .map(|signature| text(&signature["signer"], "sha256"))
            .collect();
        let signers: Vec<_> = held.verified().map(|s| s.signer().sha256()).collect();
        assert_eq!(named, signers);
        found.extend(given(held));
        found.extend(named_by_failures(result));
    }
    found
}

/// The SHA-256 of each certificate that the error of an entry of `result`
/// that failed names, the one it is about first.
fn named_by_failures(result: &Value) -> Vec<&str> {
    let mut found = Vec::new();
    for outcome in list(result, "signatures") {
        let details = &outcome["error"]["details"];
        if details["certificate"].is_object() {
            found.push(text(&details["certificate"], "sha256"));
        }
        for listed in [
            "certificates_without_crl",
            "certificates_with_expired_crl",
            "certificates_with_replaceable_crl",
        ] {
            found.extend(list(details, listed).iter().map(|c| text(c, "sha256")));
        }
    }
    found
}

fn once<'a>(all: &[&'a str]) -> Vec<&'a str> {
    let mut seen = BTreeSet::new();
    all.iter()
        .copied()
        .filter(|one| seen.insert(*one))
        .collect()
}

#[test]
fn each_included_certificate_is_the_pem_of_the_der_its_sha256_names() {
    for (input, more) in ACCEPTED {
        let result = accepted(input, &with(&[TRUSTED, more, CERTIFICATES]));
        let included = list(&result, "certificates");
        assert!(included.len() >= 2, "{input}");
        for entry in included {
            let der = der_of(text(entry, "pem"), "CERTIFICATE");
            assert_eq!(sha256(&der), text(entry, "sha256"), "{input}");
            let certificate = Certificate::from_der(&der).unwrap();
            assert_eq!(certificate.to_pem(), text(entry, "pem"), "{input}");
            assert_eq!(certificate.sha256(), text(entry, "sha256"), "{input}");
        }
    }
}

/// The CRL of `entry`, an entry of `crls` that holds its PEM.
fn included_crl(entry: &Value) -> Vec<u8> {
    let der = der_of(text(entry, "pem"), "X509 CRL");
    assert_eq!(sha256(&der), text(entry, "sha256"));
    let crl = Crl::from_der(&der).unwrap();
    assert_eq!(crl.to_pem(), text(entry, "pem"));
    assert_eq!(crl.sha256(), text(entry, "sha256"));
    der
}

/// CRL-065: a listing is the CRL the store held.
#[test]
fn each_included_crl_is_the_pem_of_the_der_its_sha256_names() {
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let supplied = std::fs::read(fixtures.join("good.crl")).unwrap();
    for (input, more) in ACCEPTED {
        let result = accepted(input, &with(&[TRUSTED, more, CRLS]));
        let crls = list(&result, "crls");
        assert_eq!(crls.len(), 1, "{input}");
        assert_eq!(included_crl(&crls[0]), supplied, "{input}");
    }
    // Two CRLs supplied: each entry holds its own.
    let two = [TRUSTED, &["--crl", "fixtures/path-root.crl"], CRLS];
    let result = accepted("tsa-good.exe", &with(&two));
    let held: Vec<_> = list(&result, "crls").iter().map(included_crl).collect();
    assert_eq!(held.len(), 2);
    let other = std::fs::read(fixtures.join("path-root.crl")).unwrap();
    assert!(held.contains(&supplied) && held.contains(&other));
}

/// CRL-065: a CRL a source retrieved is held as PEM like one supplied.
#[test]
fn a_retrieved_crl_is_included_as_pem() {
    use rssig_engine::retrieval::{CrlRequest, CrlResponse, CrlSource, CrlSourceError, SourcedCrl};
    struct Source(Vec<u8>);
    impl CrlSource for Source {
        fn crls(&mut self, request: &CrlRequest<'_>) -> Result<CrlResponse, CrlSourceError> {
            Ok(rssig_engine::retrieval::fetch_each(request, |_, _| {
                Ok(SourcedCrl::new(self.0.clone()))
            }))
        }
    }
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let path = |name: &str| fixtures.join(name).into_os_string();
    let retrieved = std::fs::read(fixtures.join("good.crl")).unwrap();
    let mut arguments: Vec<OsString> = ["rssig", "verify", "--no-system-roots", "--roots"]
        .map(Into::into)
        .into();
    arguments.push(path("root.der"));
    arguments.extend(["--time", "1800000000", "--fetch-crls"].map(Into::into));
    arguments.extend(CRLS.iter().map(Into::into));
    arguments.push(path("good-crl-discovery.exe"));
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let mut source = Source(retrieved.clone());
    let code = rssig::cli::run_with_crl_source(arguments, &mut out, &mut err, &mut source).unwrap();
    let json: Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(code, 0, "{json}");
    let result = &json["results"][0];
    assert_eq!(list(&result["crl_retrieval"], "artifacts").len(), 1);
    let crls = list(result, "crls");
    assert_eq!(crls.len(), 1);
    assert_eq!(included_crl(&crls[0]), retrieved);
}

/// A file whose signature carries, beside its path's intermediate, a
/// certificate of the same name and another key, which no path goes
/// through, and does not carry the root: the carried certificates are met
/// before the path's root.
const OFF_THE_PATH: (&str, &[&str]) = (
    "good-path-wrong-key-first.exe",
    &[
        "verify",
        "--no-system-roots",
        "--roots",
        "fixtures/path-root.der",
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
    ],
);

#[test]
fn certificates_lists_each_certificate_once_in_the_order_first_met() {
    let mut runs: Vec<(&str, Vec<&str>)> = vec![(OFF_THE_PATH.0, OFF_THE_PATH.1.into())];
    for (input, more) in ACCEPTED {
        runs.push((input, with(&[TRUSTED, more])));
        if more.is_empty() {
            // The others are accepted under `any` for their paths.
            runs.push((input, INTEGRITY_ONLY.into()));
        }
    }
    for (input, arguments) in runs {
        let result = accepted(input, &with(&[&arguments, CERTIFICATES]));
        let verification = verify_library_as(input, &arguments).unwrap();
        let included: Vec<_> = list(&result, "certificates")
            .iter()
            .map(|entry| text(entry, "sha256"))
            .collect();
        assert_eq!(once(&included), included, "{input}: listed twice");
        let reported = once(&reported(&result, &verification));
        // What only the timestamp token carries is no signer's, in no
        // SignedData's list, on no path and in no error.
        let (of_reports, of_tokens) = included.split_at(reported.len());
        assert_eq!(of_reports, reported, "{input}");
        let token_alone = input == "good-rfc3161-token-unused-certificate.msix";
        assert_eq!(of_tokens.len(), usize::from(token_alone), "{input}");
        // The file with entries that failed lists the certificate that
        // only an error names, last: no verified signature of the result
        // gives or names it.
        if input == "policy-good-primary-untrusted-then-bad-nested.exe" {
            let named = named_by_failures(&result);
            assert_eq!(named.len(), 1, "{input}");
            assert_eq!(included.last(), named.first(), "{input}");
            assert!(!given(&verification).contains(&named[0]));
            assert!(verified(&result).all(|entry| !entry.to_string().contains(named[0])));
            let listed = list(&result, "certificates").last().unwrap();
            let der = der_of(text(listed, "pem"), "CERTIFICATE");
            assert_eq!(sha256(&der), named[0], "{input}");
        }
    }
    // The file that tells the order apart: a carried certificate that is on
    // no path stands before the root, which the signature does not carry.
    let result = accepted(OFF_THE_PATH.0, &with(&[OFF_THE_PATH.1, CERTIFICATES]));
    let signature = &result["signatures"][0];
    let path: Vec<_> = list(signature, "path")
        .iter()
        .map(|name| text(name, "sha256"))
        .collect();
    // The command's JSON names the path; the library gives what the
    // signature's SignedData carries.
    let verification = verify_library_as(OFF_THE_PATH.0, OFF_THE_PATH.1).unwrap();
    let object = verification.signatures()[0].result().unwrap();
    assert_eq!(
        text(&signature["signer"], "sha256"),
        object.signer().sha256()
    );
    let carried = object.certificates();
    let off_the_path: Vec<_> = carried
        .iter()
        .map(Certificate::sha256)
        .filter(|sha256| !path.contains(sha256))
        .collect();
    assert_eq!(off_the_path.len(), 1);
    let root = *path.last().unwrap();
    assert!(carried.iter().all(|c| c.sha256() != root));
    let place = |sha256: &str| {
        let included = list(&result, "certificates");
        included
            .iter()
            .position(|entry| text(entry, "sha256") == sha256)
            .unwrap()
    };
    assert!(place(off_the_path[0]) < place(root));
}

/// The certificate a timestamp token carries beside its signer's, which no
/// path goes through and the result names nowhere, is included, after the
/// others: the library's timestamp gives it.
#[test]
fn a_token_certificate_on_no_path_is_included() {
    let input = "good-rfc3161-token-unused-certificate.msix";
    let result = accepted(input, &with(&[TRUSTED, CERTIFICATES]));
    let included = list(&result, "certificates");
    let last = included.last().unwrap();
    let certificate = Certificate::from_der(&der_of(text(last, "pem"), "CERTIFICATE")).unwrap();
    assert_eq!(certificate.subject().display, "CN=another");
    let verification = verify_library_as(input, TRUSTED).unwrap();
    assert!(!reported(&result, &verification).contains(&text(last, "sha256")));
    let signature = verification.signatures()[0].result().unwrap();
    let token = signature.timestamp().unwrap().certificates();
    assert!(token.iter().any(|c| c.sha256() == text(last, "sha256")));
    let without: Value = accepted(input, TRUSTED);
    assert!(!without.to_string().contains(text(last, "sha256")));
}

/// A bundle's result holds its members' certificates, and a member's result
/// none: the members of this bundle are signed by its nested signer.
#[test]
fn a_bundle_lists_its_members_certificates_in_its_own_result() {
    let input = "policy-appxbundle-member-signed-by-nested-signer.msixbundle";
    let result = accepted(input, &with(&[TRUSTED, &["--signatures", "any"], BOTH]));
    let members = list(&result["appx"], "bundle_packages");
    assert!(!members.is_empty());
    let included: Vec<_> = list(&result, "certificates")
        .iter()
        .map(|entry| text(entry, "sha256"))
        .collect();
    for member in members {
        let verification = &member["verification"];
        assert!(verification.get("certificates").is_none());
        // A member's result lists no CRLs: the bundle's does (CRL-065).
        assert!(verification.get("crls").is_none());
        for signature in verified(verification) {
            assert!(included.contains(&text(&signature["signer"], "sha256")));
            assert!(!list(signature, "path").is_empty());
        }
    }
}

/// What `rssig` writes for `input`, as octets.
fn written(input: &str, arguments: &[&str]) -> (u8, Vec<u8>) {
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let mut all = vec![OsString::from("rssig")];
    all.extend(
        arguments
            .iter()
            .map(|one| match one.strip_prefix("fixtures/") {
                Some(name) => fixtures.join(name).into_os_string(),
                None => OsString::from(one),
            }),
    );
    all.push(fixtures.join(input).into_os_string());
    let mut stdout = Vec::new();
    let code = rssig::cli::run(all, &mut stdout).unwrap();
    (code, stdout)
}

/// The option takes one value each time: two joined by a comma are no value
/// it knows, an argument error (exit 2), and the file is not verified.
#[test]
fn two_values_joined_by_a_comma_are_an_argument_error() {
    for joined in ["certificates,crls", "certificates crls", "crls,"] {
        let (code, stdout) = written("tsa-good.exe", &with(&[TRUSTED, &["--include", joined]]));
        let stdout = String::from_utf8_lossy(&stdout);
        assert_eq!(code, 2, "{joined}");
        assert!(!stdout.contains("\"results\""), "{joined}: {stdout}");
    }
    let (code, _) = written("tsa-good.exe", &with(&[TRUSTED, BOTH]));
    assert_eq!(code, 0);
}

/// With `--include crls` each file's result holds every CRL of the store, so
/// the limit of the whole document is spent once for each file: two files
/// that fit it without the option do not with it, and the second is refused
/// as `total_report_bytes`.
#[test]
fn each_files_result_holds_the_stores_crls_toward_the_total_limit() {
    // A CRL of 34,567 octets that no path uses: about 47 KB as PEM in each
    // result, beside under 2 KB of the answer itself. One such result fits
    // the limit and two do not.
    let store = &[
        "--crl",
        "fixtures/crl-unrelated-1500-entries.crl",
        "--max-total-report-bytes",
        "75000",
        "fixtures/tsa-good.exe",
    ];
    let document = |include: &[&str]| -> (u8, Value) {
        let (code, stdout) = written("tsa-good.exe", &with(&[TRUSTED, include, store]));
        (code, serde_json::from_slice(&stdout).unwrap())
    };
    let (code, plain) = document(&[]);
    assert_eq!(code, 0, "{plain}");
    assert_eq!(list(&plain, "results").len(), 2);
    let (code, asked) = document(CRLS);
    assert_eq!(code, 1, "{asked}");
    let results = list(&asked, "results");
    assert_eq!(results[0]["ok"], true);
    assert_eq!(list(&results[0], "crls").len(), 2);
    assert!(
        list(&results[0], "crls")
            .iter()
            .all(|crl| crl.get("pem").is_some())
    );
    let details = &results[1]["error"]["details"];
    assert_eq!(details["resource"], "total_report_bytes", "{asked}");
}

/// A file that verification rejects: its result is the same octets with and
/// without each value of `--include`, whatever the failure names.
#[test]
fn a_rejected_file_is_the_same_bytes_with_and_without_each_option() {
    let revoked: &[&str] = &[
        "verify",
        "--no-system-roots",
        "--roots",
        "fixtures/root.der",
        "--crl",
        "fixtures/revoked.crl",
        "--time",
        "1800000000",
    ];
    let any: &[&str] = &["--signatures", "any"];
    let rejected: [(&str, Vec<&str>); 6] = [
        // The signer is revoked: the error names the certificate and the CRL.
        ("good-pe64.exe", revoked.into()),
        // The primary's path fails: the error names a certificate.
        (
            "policy-good-primary-untrusted-then-bad-nested.exe",
            TRUSTED.into(),
        ),
        // A later signer of an RDP file fails after one verified.
        ("bad-rdp-good-then-bad-signers.rdp", TRUSTED.into()),
        // A bundle whose member fails after the bundle's own signature held.
        (
            "policy-appxbundle-child-other-signer.msixbundle",
            with(&[TRUSTED, any]),
        ),
        // A limit of the verification.
        ("limit-certificate-name-1048577.msix", TRUSTED.into()),
        // A file of no supported format.
        ("root.der", INTEGRITY_ONLY.into()),
    ];
    for (input, arguments) in rejected {
        let (code, plain) = written(input, &arguments);
        assert_eq!(code, 1, "{input}");
        for include in [CERTIFICATES, CRLS, BOTH] {
            let (with_code, with_option) = written(input, &with(&[&arguments, include]));
            assert_eq!(
                (with_code, &with_option),
                (1, &plain),
                "{input} {include:?}"
            );
        }
    }
}

/// `result` without what the two values add.
fn without_included(result: &Value) -> Value {
    let mut result = result.clone();
    let members = result.as_object_mut().unwrap();
    members.remove("certificates");
    members.remove("crls");
    result
}

/// An accepted file's result with the options is its result without them
/// and, beside it, `certificates` and `crls`, each entry a SHA-256 and a
/// PEM; each value adds its own member alone, and without one its list is
/// not in the result.
#[test]
fn the_options_add_only_certificates_and_pem() {
    for (input, more) in ACCEPTED {
        let plain = accepted(input, &with(&[TRUSTED, more]));
        assert!(plain.get("certificates").is_none(), "{input}");
        assert!(plain.get("crls").is_none(), "{input}");
        let both = accepted(input, &with(&[TRUSTED, more, BOTH]));
        assert!(!list(&both, "certificates").is_empty(), "{input}");
        assert!(!list(&both, "crls").is_empty(), "{input}");
        for entry in list(&both, "certificates")
            .iter()
            .chain(list(&both, "crls"))
        {
            let members: Vec<_> = entry.as_object().unwrap().keys().collect();
            assert_eq!(members, ["pem", "sha256"], "{input}");
        }
        assert_eq!(without_included(&both), plain, "{input}");
        let certificates = accepted(input, &with(&[TRUSTED, more, CERTIFICATES]));
        assert_eq!(
            certificates["certificates"], both["certificates"],
            "{input}"
        );
        assert!(certificates.get("crls").is_none(), "{input}");
        let crls = accepted(input, &with(&[TRUSTED, more, CRLS]));
        assert!(crls.get("certificates").is_none(), "{input}");
        assert_eq!(crls["crls"], both["crls"], "{input}");
        // A value given twice counts once.
        let twice = accepted(input, &with(&[TRUSTED, more, CERTIFICATES, BOTH]));
        assert_eq!(twice, both, "{input}");
    }
    // Where a result lists no CRLs, `--include crls` adds nothing.
    let no_revocation: &[&str] = &[
        "verify",
        "--no-system-roots",
        "--roots",
        "fixtures/root.der",
        "--no-revocation",
        "--time",
        "1800000000",
    ];
    for policy in [no_revocation, INTEGRITY_ONLY] {
        let plain = accepted("tsa-good.exe", policy);
        assert_eq!(accepted("tsa-good.exe", &with(&[policy, CRLS])), plain);
    }
}

/// `path` names the certificates of the path the library's result gives
/// beside it, in its order, by the subject and SHA-256 the objects give,
/// for every signer, timestamp and bundle member; a signer or timestamp no
/// path was required of has no `path`.
#[test]
fn a_path_names_the_certificates_of_the_chain_beside_it() {
    let named = |path: Option<&CertificatePath>| -> Value {
        on_path(path)
            .iter()
            .map(|certificate| {
                serde_json::json!({
                    "subject": certificate.subject().display,
                    "sha256": certificate.sha256(),
                })
            })
            .collect()
    };
    let mut paths = 0;
    for (input, more) in ACCEPTED {
        let arguments = with(&[TRUSTED, more]);
        let result = accepted(input, &arguments);
        let verification = verify_library_as(input, &arguments).unwrap();
        let held = held_results(&verification);
        assert_eq!(results(&result).len(), held.len(), "{input}");
        for (result, held) in results(&result).into_iter().zip(held) {
            let mut objects = held.verified();
            for signature in verified(result) {
                let object = objects.next().unwrap();
                assert!(object.path().is_some(), "{input}");
                assert!(signature["time"].is_object(), "{input}");
                assert_eq!(signature["path"], named(object.path()), "{input}");
                let timestamp = &signature["timestamp"];
                assert_eq!(
                    timestamp.is_object(),
                    object.timestamp().is_some(),
                    "{input}"
                );
                if let Some(object) = object.timestamp() {
                    assert_eq!(timestamp["path"], named(object.path()), "{input}");
                    paths += 1;
                }
                paths += 1;
            }
            assert!(objects.next().is_none(), "{input}");
        }
        if more.is_empty() {
            let result = accepted(input, INTEGRITY_ONLY);
            let verification = verify_library_as(input, INTEGRITY_ONLY).unwrap();
            let held = held_results(&verification);
            assert_eq!(results(&result).len(), held.len(), "{input}");
            for (result, held) in results(&result).into_iter().zip(held) {
                for signature in list(result, "signatures") {
                    assert!(signature.get("time").is_none(), "{input}");
                    assert!(signature.get("path").is_none(), "{input}");
                    let timestamp = &signature["timestamp"];
                    assert!(timestamp.get("path").is_none(), "{input}");
                }
                for object in held.verified() {
                    assert!(object.path().is_none(), "{input}");
                    let timestamp = object.timestamp();
                    assert!(timestamp.is_none_or(|t| t.path().is_none()), "{input}");
                }
            }
        }
    }
    // 64 signers of the RDP file, the bundles' members and two timestamps.
    assert!(paths > 70, "{paths}");
    // The last name of a path is the configured root's.
    let result = accepted("tsa-good.exe", TRUSTED);
    let path = list(&result["signatures"][0], "path");
    assert_eq!(
        text(path.last().unwrap(), "sha256"),
        fixture_sha256("root.der")
    );
}
