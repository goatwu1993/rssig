use rssig::cli;
use rssig_engine::domain::{Answer, CommandReport, FileFailure, FileResult, VerificationError};
use rssig_engine::{Rejection, Verification};
use serde_json::Value;
use std::{
    ffi::OsString,
    path::{Path, PathBuf},
};

pub struct Output {
    pub exit_code: u8,
    pub json: Value,
    report: CommandReport<FileResult>,
}

impl Output {
    /// The first file's answer, read back through the public domain types.
    pub fn success(&self) -> &Answer {
        match &self.report.results[0] {
            FileResult::Success(result) => &result.answer,
            FileResult::Failure(failure) => {
                panic!("expected verification success: {}", failure.error)
            }
        }
    }

    /// The first file's typed error, read back through the public domain types.
    pub fn failure(&self) -> &VerificationError {
        &self.rejected().error
    }

    /// The first file's result as a rejected file's: its error, and beside
    /// it the policy, the signatures and the warnings.
    pub fn rejected(&self) -> &FileFailure {
        match &self.report.results[0] {
            FileResult::Failure(failure) => failure,
            FileResult::Success(_) => panic!("expected verification failure"),
        }
    }
}

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}

/// A committed certificate fixture, decoded, for tests that check the
/// fixture itself is what a case assumes.
pub fn fixture_certificate(name: &str) -> x509_cert::Certificate {
    <x509_cert::Certificate as x509_cert::der::Decode>::from_der(
        &std::fs::read(fixture(name)).unwrap(),
    )
    .unwrap()
}

/// A committed CRL fixture, decoded, for tests that check the fixture itself
/// is what a case assumes.
pub fn fixture_crl(name: &str) -> x509_cert::crl::CertificateList {
    <x509_cert::crl::CertificateList as x509_cert::der::Decode>::from_der(
        &std::fs::read(fixture(name)).unwrap(),
    )
    .unwrap()
}

/// What the library returns for the fixture `input` under the roots and CRLs
/// of these fixtures at `time`, for an assertion about what the command's
/// JSON does not print: a certificate's fields, the certificates a signature
/// carries, a path's `required_eku`, a CRL's header. With no CRL, revocation
/// is not checked.
pub fn verify_library(
    input: &str,
    roots: &[&str],
    crls: &[&str],
    time: u64,
) -> Result<Verification, Rejection> {
    let mut arguments = vec!["verify", "--no-system-roots"];
    for root in roots {
        arguments.extend(["--roots", root]);
    }
    for crl in crls {
        arguments.extend(["--crl", crl]);
    }
    if crls.is_empty() {
        arguments.push("--no-revocation");
    }
    let time = time.to_string();
    arguments.extend(["--time", &time]);
    verify_library_as(input, &arguments)
}

/// What the library returns for the fixture `input` at `time` when no path
/// is required (`--integrity-only`).
pub fn verify_library_integrity(input: &str, time: u64) -> Result<Verification, Rejection> {
    verify_library_as(
        input,
        &["verify", "--integrity-only", "--time", &time.to_string()],
    )
}

/// What the library returns for the fixture `input` under the policy the
/// command builds of `arguments`, the array [`run_fixture`] takes: the same
/// roots, CRLs, validation time and options, so that an assertion about the
/// library's objects is about the verification the command ran. `--include`
/// is read and changes nothing here, as the result holds every object. An
/// argument that is not one of the command's policy (CRL retrieval, a host
/// limit) panics.
pub fn verify_library_as(input: &str, arguments: &[&str]) -> Result<Verification, Rejection> {
    use rssig_engine::{RevocationPolicy, SignaturePolicy, TrustStore, VerifyOptions};
    let read = |name: &str| {
        let name = name.strip_prefix("fixtures/").unwrap_or(name);
        std::fs::read(fixture(name)).unwrap()
    };
    let mut store = TrustStore::default();
    let (mut integrity_only, mut revocation) = (false, RevocationPolicy::Required);
    let (mut allow_sha1, mut critical_tsa_eku, mut countersignature_content_type) =
        (false, false, false);
    let (mut signatures, mut time) = (SignaturePolicy::All, None);
    let mut rest = arguments.iter().copied();
    assert_eq!(
        rest.next(),
        Some("verify"),
        "the verify command's arguments"
    );
    while let Some(argument) = rest.next() {
        let mut value = || {
            rest.next()
                .unwrap_or_else(|| panic!("{argument} takes a value"))
        };
        match argument {
            "--no-system-roots" => {}
            "--integrity-only" => integrity_only = true,
            "--no-revocation" => revocation = RevocationPolicy::Disabled,
            "--allow-sha1" => allow_sha1 = true,
            "--require-critical-tsa-eku" => critical_tsa_eku = true,
            "--allow-countersignature-content-type" => countersignature_content_type = true,
            "--roots" => store.add_roots(&read(value())).unwrap(),
            "--crl" => store.add_crl(&read(value())).unwrap(),
            "--time" => time = Some(value().parse::<u64>().unwrap()),
            "--include" => {
                value();
            }
            "--signatures" => {
                signatures = match value() {
                    "all" => SignaturePolicy::All,
                    "any" => SignaturePolicy::Any,
                    other => panic!("--signatures {other}"),
                }
            }
            other => panic!("verify_library_as does not read {other}"),
        }
    }
    let time = time.expect("a test pins --time");
    let mut options = match integrity_only {
        true => VerifyOptions::integrity_only(time),
        false => VerifyOptions::trusted_with_revocation(&store, time, revocation),
    };
    options.allow_sha1 = allow_sha1;
    options.require_critical_tsa_eku = critical_tsa_eku;
    options.allow_countersignature_content_type = countersignature_content_type;
    options.signatures = signatures;
    // The hint the command gives: the input's extension alone.
    let hint = Path::new(input)
        .extension()
        .and_then(|extension| extension.to_str())
        .map(|extension| format!("input.{extension}"));
    rssig_engine::verify::verify_with_hint(&read(input), hint.as_deref(), &options)
}

/// The first verified signature of a library result, in file order.
pub fn first_verified(verification: &Verification) -> &rssig_engine::VerifiedSignature {
    verification
        .verified()
        .next()
        .expect("a verified signature")
}

/// A certificate's decoded fields as JSON, as `rssig_engine::inspect::certificate`
/// reports them: `sha256`, `der_hex`, `subject`, `issuer`, `extensions`,
/// `extended_key_usage`, `key_usage`, `basic_constraints` and the rest.
pub fn certificate_report(certificate: &rssig_engine::x509::Certificate) -> Value {
    serde_json::to_value(rssig_engine::inspect::certificate(certificate)).unwrap()
}

/// The certificates the first verified signature of a library result holds,
/// each as [`certificate_report`] gives it: `certificate` (the signer),
/// `embedded_certificates` (those its SignedData carries), `chain` (its path,
/// `null` when none was required) and, of a timestamped signature,
/// `timestamp` with the TSA's `certificate`, its `chain` and the
/// `embedded_certificates` an RFC 3161 token carries.
pub fn certificate_reports(verification: &Verification) -> Value {
    let reports = |certificates: &[rssig_engine::x509::Certificate]| -> Vec<Value> {
        certificates.iter().map(certificate_report).collect()
    };
    let chain = |path: Option<&rssig_engine::CertificatePath>| {
        path.map(|path| reports(path.certificates()))
    };
    let signature = first_verified(verification);
    let mut held = serde_json::json!({
        "certificate": certificate_report(signature.signer()),
        "embedded_certificates": reports(signature.certificates()),
        "chain": chain(signature.path()),
    });
    if let Some(timestamp) = signature.timestamp() {
        held["timestamp"] = serde_json::json!({
            "certificate": certificate_report(timestamp.signer()),
            "embedded_certificates": reports(&timestamp.certificates()),
            "chain": chain(timestamp.path()),
        });
    }
    held
}

/// The certificate `details.certificate` names in the failure of `input`
/// against the root and CRLs of these fixtures, taken from the library's error,
/// which holds its bytes where the JSON gives its SHA-256 and subject
/// (PATH-042). With no CRL, revocation is not checked.
pub fn named_by_the_error(
    input: &str,
    root: &str,
    crls: &[&str],
) -> rssig_engine::x509::Certificate {
    let error = verify_library(input, &[root], crls, 1_800_000_000)
        .unwrap_err()
        .into_error();
    let sha256 = error.details["certificate"]["sha256"].as_str().unwrap();
    let der = error.certificate_der(sha256).unwrap();
    rssig_engine::x509::Certificate::from_der(der).unwrap()
}

/// The SHA-256 of a committed fixture's bytes, in hex, as a result names a
/// certificate or a CRL.
pub fn fixture_sha256(name: &str) -> String {
    use sha2::Digest;
    format!(
        "{:x}",
        sha2::Sha256::digest(std::fs::read(fixture(name)).unwrap())
    )
}

pub fn run_fixture(input: &str, arguments: &[&str]) -> Output {
    let mut args = vec![OsString::from("rssig")];
    args.extend(arguments.iter().map(|s| match s.strip_prefix("fixtures/") {
        Some(name) => fixture(name).into_os_string(),
        None => OsString::from(s),
    }));
    args.push(fixture(input).into_os_string());
    let mut stdout = Vec::new();
    let exit_code = cli::run(args, &mut stdout).unwrap();
    assert!(stdout.ends_with(b"\n"));
    let json: Value = serde_json::from_slice(&stdout).expect("exactly one JSON document");
    // The public domain types must deserialize every verification/argument result.
    let report: CommandReport<FileResult> = serde_json::from_value(json.clone()).unwrap();
    Output {
        exit_code,
        json,
        report,
    }
}

pub fn expect_command_error(input: &str, arguments: &[&str], fragment: &str) {
    let mut args = vec![OsString::from("rssig")];
    args.extend(arguments.iter().map(OsString::from));
    args.push(fixture(input).into_os_string());
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    assert_eq!(
        cli::run_with_writers(args, &mut stdout, &mut stderr).unwrap(),
        2
    );
    assert!(stdout.is_empty());
    assert!(serde_json::from_slice::<Value>(&stderr).is_err());
    let text = String::from_utf8(stderr).unwrap();
    assert!(text.starts_with("error:"));
    assert!(text.contains(fragment));
}

pub fn expect_success(output: &Output) {
    assert_eq!(output.exit_code, 0);
    assert_eq!(output.json["schema_version"], 2);
    assert_eq!(output.json["command"], "verify");
    assert_eq!(output.json["ok"], true);
    assert_eq!(output.json["results"].as_array().unwrap().len(), 1);
    assert_eq!(output.json["results"][0]["ok"], true);
    assert!(output.json.get("type").is_none());
    assert!(output.json.get("error").is_none());
}

pub fn expect_failure(
    output: &Output,
    exit: u8,
    code: &str,
    title: &str,
    stage: Option<&str>,
    fragment: Option<&str>,
) {
    assert_eq!(output.exit_code, exit);
    assert_eq!(output.json["schema_version"], 2);
    assert_eq!(output.json["command"], "verify");
    assert_eq!(output.json["ok"], false);
    assert!(output.json.get("error").is_none());
    assert_eq!(output.json["results"].as_array().unwrap().len(), 1);
    assert_eq!(output.json["results"][0]["ok"], false);
    let error = &output.json["results"][0]["error"];
    assert_eq!(error["code"], code);
    assert_eq!(error["title"], title);
    assert_eq!(
        error["type"],
        format!("https://github.com/goatwu1993/rssig/blob/main/docs/problems.md#{code}")
    );
    for field in ["type", "title", "detail"] {
        assert_eq!(output.json[field], error[field]);
    }
    assert_eq!(error["detail"], error["message"]);
    assert!(error["detail"].as_str().is_some_and(|s| !s.is_empty()));
    assert!(error.get("status").is_none());
    assert!(output.json.get("status").is_none());
    if let Some(stage) = stage {
        assert_eq!(error["stage"], stage);
    }
    if let Some(fragment) = fragment {
        assert!(
            error["detail"].as_str().unwrap().contains(fragment),
            "expected {fragment:?}, got {}",
            error["detail"]
        );
    }
}
pub const TRUSTED_NO_REVOCATION: &[&str] = &[
    "verify",
    "--no-system-roots",
    "--roots",
    "fixtures/root.der",
    "--no-revocation",
    "--time",
    "1800000000",
];
pub const INTEGRITY: &[&str] = &["verify", "--integrity-only", "--time", "1800000000"];
pub const TRUSTED: &[&str] = &[
    "verify",
    "--no-system-roots",
    "--roots",
    "fixtures/root.der",
    "--crl",
    "fixtures/good.crl",
    "--time",
    "1800000000",
];
pub const AFTER_CERTIFICATE_EXPIRY: &[&str] = &[
    "verify",
    "--no-system-roots",
    "--roots",
    "fixtures/root.der",
    "--no-revocation",
    "--time",
    "1800020000",
];
pub const REVOKED: &[&str] = &[
    "verify",
    "--no-system-roots",
    "--roots",
    "fixtures/root.der",
    "--crl",
    "fixtures/revoked.crl",
    "--time",
    "1800000000",
];
pub const EXPIRED_CRL: &[&str] = &[
    "verify",
    "--no-system-roots",
    "--roots",
    "fixtures/root.der",
    "--crl",
    "fixtures/expired.crl",
    "--time",
    "1800000000",
];
pub const FORGED_CRL: &[&str] = &[
    "verify",
    "--no-system-roots",
    "--roots",
    "fixtures/root.der",
    "--crl",
    "fixtures/forged.crl",
    "--time",
    "1800000000",
];
pub const UNRELATED_ROOT: &[&str] = &[
    "verify",
    "--no-system-roots",
    "--roots",
    "fixtures/unrelated-root.der",
    "--no-revocation",
    "--time",
    "1800000000",
];
pub const MISSING_CRL_POLICY: &[&str] = &[
    "verify",
    "--no-system-roots",
    "--roots",
    "fixtures/root.der",
    "--time",
    "1800000000",
];
pub const INVALID_TIME: &[&str] = &["verify", "--integrity-only", "--time", "invalid"];
pub const INTERMEDIATE_CRLS: &[&str] = &[
    "verify",
    "--no-system-roots",
    "--roots",
    "fixtures/root.der",
    "--crl",
    "fixtures/good.crl",
    "--crl",
    "fixtures/good-intermediate.crl",
    "--time",
    "1800000000",
];
pub const FUTURE_CRL: &[&str] = &[
    "verify",
    "--no-system-roots",
    "--roots",
    "fixtures/root.der",
    "--crl",
    "fixtures/bad-crl-not-yet-valid.crl",
    "--time",
    "1800000000",
];
pub const ALLOW_SHA1_TRUSTED: &[&str] = &[
    "verify",
    "--no-system-roots",
    "--roots",
    "fixtures/root.der",
    "--crl",
    "fixtures/good.crl",
    "--time",
    "1800000000",
    "--allow-sha1",
];
pub const ALLOW_SHA1_INTEGRITY: &[&str] = &[
    "verify",
    "--integrity-only",
    "--time",
    "1800000000",
    "--allow-sha1",
];

/// A directory of its own under the system temporary directory for one test,
/// removed when it is dropped, a panic included.
pub struct Scratch(pub PathBuf);
impl Scratch {
    pub fn new(test: &str) -> Self {
        let path = std::env::temp_dir().join(format!("rssig-{test}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
