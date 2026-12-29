//! Injected diagnostic logging observes verification and never changes its result.
#![cfg(feature = "verify")]
#[path = "common/crosscheck.rs"]
mod crosscheck;
#[path = "common/whole.rs"]
mod whole;
use rssig_engine::{
    TrustStore, VerifyOptions,
    domain::{ErrorCode, PolicyTrust, Stage},
    format::Format,
    log::{Level, Logger, Record},
    verify::Verifier,
};
use std::sync::Mutex;
use whole::Whole;

const NOW: u64 = 1_800_000_000;
const GOOD: &[u8] = include_bytes!("../../tests/fixtures/good-pe64.exe");
const BAD_DIGEST: &[u8] = include_bytes!("../../tests/fixtures/bad-image-digest.exe");

/// Retains every record at or above `minimum`.
struct Capture {
    minimum: Level,
    records: Mutex<Vec<(Level, Stage, String)>>,
}
impl Capture {
    fn new(minimum: Level) -> Self {
        Self {
            minimum,
            records: Mutex::new(Vec::new()),
        }
    }
    fn records(&self) -> Vec<(Level, Stage, String)> {
        self.records.lock().unwrap().clone()
    }
    fn has(&self, level: Level, stage: Stage, fragment: &str) -> bool {
        self.records()
            .iter()
            .any(|(l, s, message)| *l == level && *s == stage && message.contains(fragment))
    }
}
impl Logger for Capture {
    fn enabled(&self, level: Level) -> bool {
        level >= self.minimum
    }
    fn log(&self, record: &Record<'_>) {
        assert!(record.level >= self.minimum, "disabled level was delivered");
        self.records
            .lock()
            .unwrap()
            .push((record.level, record.stage, record.message.to_string()));
    }
}

fn trusted_store() -> TrustStore {
    let mut store = TrustStore::default();
    store
        .add_roots(include_bytes!("../../tests/fixtures/root.der"))
        .unwrap();
    store
        .add_crl(include_bytes!("../../tests/fixtures/good.crl"))
        .unwrap();
    store
}

#[test]
fn logger_observes_success_without_changing_the_report() {
    let options = VerifyOptions::integrity_only(NOW);
    let capture = Capture::new(Level::Debug);
    let logged = Verifier::new(&options)
        .with_logger(&capture)
        .verify(GOOD)
        .unwrap();
    let plain = rssig_engine::verify(GOOD, &options).unwrap();
    assert_eq!(logged.whole(), plain.whole());
    assert!(capture.has(Level::Debug, Stage::Input, "pe_authenticode"));
    assert!(capture.has(Level::Debug, Stage::Cms, "signer(s)"));
    assert!(capture.has(
        Level::Info,
        Stage::Cms,
        logged.signatures()[0].result().unwrap().signer().sha256()
    ));
    // Integrity-only is an explicitly weakened policy and is called out.
    assert!(capture.has(Level::Warn, Stage::Configuration, "integrity-only"));
    assert!(
        !capture
            .records()
            .iter()
            .any(|(_, stage, _)| *stage == Stage::CertificateChain)
    );
}

#[test]
fn logger_reports_trusted_path_without_policy_warnings() {
    let store = trusted_store();
    let options = VerifyOptions::trusted(&store, NOW);
    let capture = Capture::new(Level::Debug);
    let report = Verifier::new(&options)
        .with_logger(&capture)
        .verify_as(GOOD, Format::Pe)
        .unwrap();
    assert_eq!(report.policy().trust, PolicyTrust::Roots);
    let path = report.signatures()[0].result().unwrap().path().unwrap();
    assert!(capture.has(Level::Debug, Stage::CertificateChain, "certificate path"));
    // LIB-T026: the status as the JSON result writes it, never `Good`.
    let status = path.revocation().status;
    assert_eq!(status, rssig_engine::domain::RevocationStatus::Good);
    assert_eq!(serde_json::to_value(status).unwrap(), "good");
    assert!(capture.has(
        Level::Debug,
        Stage::CertificateChain,
        "; revocation status good"
    ));
    assert!(
        !capture
            .records()
            .iter()
            .any(|(level, _, _)| *level == Level::Warn)
    );
}

/// The records of a signer say what its result says: the signing time, and of
/// its path the length, the time it was judged at and the revocation status,
/// for a signature of a PE and for a signer of an RDP file, which log apart.
#[test]
fn logger_gives_each_signers_time_and_path_as_the_result_does() {
    let store = trusted_store();
    // Later than the fixtures' signing time, so that the two are told apart.
    let options = VerifyOptions::trusted(&store, NOW + 60);
    for (file, format) in [
        (
            &include_bytes!("../../tests/fixtures/good-rfc3161.exe")[..],
            Format::Pe,
        ),
        (
            include_bytes!("../../tests/fixtures/good-rdp-rfc3161.rdp"),
            Format::Rdp,
        ),
    ] {
        let capture = Capture::new(Level::Debug);
        let report = Verifier::new(&options)
            .with_logger(&capture)
            .verify_as(file, format)
            .unwrap();
        let signature = report.signatures()[0].result().unwrap();
        let time = signature.timestamp().unwrap().signing_time();
        let path = signature.path().unwrap();
        assert_eq!(time, NOW);
        assert_eq!(path.validation_time(), time);
        let logged: Vec<_> = capture
            .records()
            .into_iter()
            .map(|(_, _, message)| message)
            .filter(|m| m.starts_with("timestamp verified") || m.starts_with("certificate path"))
            .collect();
        let expected = [
            format!("timestamp verified: signing time {time}"),
            format!(
                "certificate path of {} certificate(s) validated at {time}; revocation status good",
                path.certificates().len()
            ),
        ];
        assert_eq!(logged, expected, "{format:?}");
    }
}

#[test]
fn logger_reports_weakened_policies() {
    let store = trusted_store();
    let mut options = VerifyOptions::trusted_with_revocation(
        &store,
        NOW,
        rssig_engine::verify::RevocationPolicy::Disabled,
    );
    options.allow_sha1 = true;
    let capture = Capture::new(Level::Warn);
    Verifier::new(&options)
        .with_logger(&capture)
        .verify(GOOD)
        .unwrap();
    assert!(capture.has(Level::Warn, Stage::Configuration, "revocation"));
    assert!(capture.has(Level::Warn, Stage::Configuration, "SHA-1"));
    assert_eq!(capture.records().len(), 2);
}

#[test]
fn logger_observes_failure_without_changing_the_error() {
    let options = VerifyOptions::integrity_only(NOW);
    let capture = Capture::new(Level::Debug);
    let logged = Verifier::new(&options)
        .with_logger(&capture)
        .verify_with_hint(BAD_DIGEST, Some("input.exe"))
        .unwrap_err();
    let plain = rssig_engine::verify::verify_with_hint(BAD_DIGEST, Some("input.exe"), &options)
        .unwrap_err();
    assert_eq!(logged.error().code, ErrorCode::ImageDigestMismatch);
    assert_eq!(logged.whole(), plain.whole());
    assert!(capture.has(Level::Warn, logged.error().stage, &logged.error().message));
    // LIB-T026: the code as the JSON result writes it, never `ImageDigestMismatch`.
    assert!(capture.has(
        Level::Warn,
        logged.error().stage,
        "verification failed (image_digest_mismatch): "
    ));
    // No signer is announced for a file whose digest does not match.
    assert!(
        !capture
            .records()
            .iter()
            .any(|(level, _, _)| *level == Level::Info)
    );
}

#[test]
fn unsupported_input_fails_identically_with_a_logger() {
    let options = VerifyOptions::integrity_only(NOW);
    let capture = Capture::new(Level::Debug);
    let logged = Verifier::new(&options)
        .with_logger(&capture)
        .verify(b"not a signed container")
        .unwrap_err();
    let plain = rssig_engine::verify(b"not a signed container", &options).unwrap_err();
    assert_eq!(logged.whole(), plain.whole());
    assert!(capture.has(Level::Warn, logged.error().stage, "verification failed"));
}

/// Every error detection raises, before a parser runs, fails identically with
/// and without a logger: an unsupported format, named or not, and a WSH file
/// of mixed signature styles (CAT-T002).
#[test]
fn detection_errors_fail_identically_with_a_logger() {
    let options = VerifyOptions::integrity_only(NOW);
    for name in [
        "unsupported-format-catalog.cat",
        "unsupported-format.mof",
        "bad-wsh-mixed.vbs",
    ] {
        let bytes = std::fs::read(format!("../tests/fixtures/{name}")).unwrap();
        let capture = Capture::new(Level::Debug);
        let logged = Verifier::new(&options)
            .with_logger(&capture)
            .verify(&bytes)
            .unwrap_err();
        let plain = rssig_engine::verify(&bytes, &options).unwrap_err();
        assert_eq!(
            logged.error().stage,
            if name.ends_with(".vbs") {
                rssig_engine::domain::Stage::Wsh
            } else {
                rssig_engine::domain::Stage::Input
            },
            "{name}"
        );
        assert_eq!(
            plain.error().causes,
            vec![plain.error().message.clone()],
            "{name}"
        );
        assert_eq!(logged.whole(), plain.whole(), "{name}");
    }
}

#[test]
fn disabled_levels_are_never_delivered() {
    struct Off;
    impl Logger for Off {
        fn enabled(&self, _: Level) -> bool {
            false
        }
        fn log(&self, _: &Record<'_>) {
            panic!("a disabled logger received a record");
        }
    }
    let options = VerifyOptions::integrity_only(NOW);
    Verifier::new(&options)
        .with_logger(&Off)
        .verify(GOOD)
        .unwrap();
    Verifier::new(&options)
        .with_logger(&Off)
        .verify(BAD_DIGEST)
        .unwrap_err();

    let info = Capture::new(Level::Info);
    Verifier::new(&options)
        .with_logger(&info)
        .verify(GOOD)
        .unwrap();
    assert!(!info.records().is_empty());
}

#[test]
fn verifier_without_logger_matches_free_functions() {
    let options = VerifyOptions::integrity_only(NOW);
    assert_eq!(
        Verifier::new(&options).verify(GOOD).unwrap().whole(),
        rssig_engine::verify(GOOD, &options).unwrap().whole()
    );
    assert_eq!(
        Verifier::new(&options)
            .verify(BAD_DIGEST)
            .unwrap_err()
            .whole(),
        rssig_engine::verify(BAD_DIGEST, &options)
            .unwrap_err()
            .whole()
    );
}

#[test]
fn logging_keeps_verification_shareable_across_threads() {
    fn shareable<T: Send + Sync>(_: &T) {}
    let options = VerifyOptions::integrity_only(NOW);
    let capture = Capture::new(Level::Info);
    let verifier = Verifier::new(&options).with_logger(&capture);
    shareable(&verifier);
    std::thread::scope(|scope| {
        for _ in 0..2 {
            scope.spawn(|| verifier.verify(GOOD).unwrap());
        }
    });
    assert_eq!(
        capture
            .records()
            .iter()
            .filter(|(level, _, _)| *level == Level::Info)
            .count(),
        2
    );
}

/// POLICY-001 under a logger: the policy `any` is announced, and the primary
/// failure it sets aside is logged with its stage, code (as the JSON result
/// writes it, LIB-T026) and depth; under `all` neither appears.
#[test]
fn the_signature_policy_any_and_each_set_aside_failure_are_logged() {
    use rssig_engine::verify::SignaturePolicy;
    let file = include_bytes!("../../tests/fixtures/policy-bad-primary-good-nested.exe");
    for (policy, logged) in [(SignaturePolicy::Any, true), (SignaturePolicy::All, false)] {
        let options = VerifyOptions {
            signatures: policy,
            ..VerifyOptions::integrity_only(NOW)
        };
        let capture = Capture::new(Level::Warn);
        let _ = Verifier::new(&options).with_logger(&capture).verify(file);
        assert_eq!(
            capture.has(Level::Warn, Stage::Configuration, "signature policy `any`"),
            logged
        );
        assert_eq!(
            capture.has(
                Level::Warn,
                Stage::Cms,
                "nested depth 0 set aside under `any` (invalid_signature)"
            ),
            logged
        );
    }
}

/// A nested signature set aside whole under `any`, one that does not parse or
/// one of two SignerInfos (CMS-017), has a record too, like a nested signature
/// that fails its checks.
#[test]
fn a_malformed_nested_signature_set_aside_under_any_is_logged() {
    for file in [
        &include_bytes!("../../tests/fixtures/policy-good-primary-malformed-nested.exe")[..],
        include_bytes!("../../tests/fixtures/cms-017-nested-two-signers.exe"),
    ] {
        let options = VerifyOptions {
            signatures: rssig_engine::verify::SignaturePolicy::Any,
            ..VerifyOptions::integrity_only(NOW)
        };
        let capture = Capture::new(Level::Warn);
        Verifier::new(&options)
            .with_logger(&capture)
            .verify(file)
            .unwrap();
        assert!(capture.has(
            Level::Warn,
            Stage::Cms,
            "nested depth 1 set aside under `any` (malformed_cms)"
        ));
    }
}

/// Under `any`, a failed signature whose unsigned attributes cannot be read
/// (here two nested-signature attributes, which CMS-009 rejects) has no
/// nested signature to check, and a record says so.
#[test]
fn unreadable_unsigned_attributes_of_a_failed_signature_are_logged_under_any() {
    let file = include_bytes!("../../tests/fixtures/bad-cms-duplicate-nested.exe");
    let options = VerifyOptions {
        signatures: rssig_engine::verify::SignaturePolicy::Any,
        ..VerifyOptions::integrity_only(NOW)
    };
    let capture = Capture::new(Level::Warn);
    let rejection = Verifier::new(&options)
        .with_logger(&capture)
        .verify(file)
        .unwrap_err();
    assert_eq!(rejection.error().code, ErrorCode::InvalidSignature);
    assert_eq!(rejection.signatures().len(), 1);
    assert!(capture.has(Level::Warn, Stage::Cms, "nested signatures are not checked"));
}

/// PATH-T054: the search goes on past a path that carries an EKU for a
/// signer without one (PATH-007, PATH-009): the first issuer offered, which
/// lists code signing, is rejected and logged, and the path through the
/// second is accepted.
#[test]
fn a_path_that_carries_an_eku_is_rejected_and_the_search_goes_on() {
    let mut store = TrustStore::default();
    store
        .add_roots(include_bytes!("../../tests/fixtures/path-root.der"))
        .unwrap();
    for crl in [
        &include_bytes!("../../tests/fixtures/path-root.crl")[..],
        include_bytes!("../../tests/fixtures/path-issuer.crl"),
    ] {
        store.add_crl(crl).unwrap();
    }
    let options = VerifyOptions::trusted(&store, NOW);
    let capture = Capture::new(Level::Debug);
    let report = Verifier::new(&options)
        .with_logger(&capture)
        .verify_as(
            include_bytes!("../../tests/fixtures/good-path-leaf-no-eku-eku-issuer-first.exe"),
            Format::Pe,
        )
        .unwrap();
    assert_eq!(report.policy().trust, PolicyTrust::Roots);
    assert!(report.signatures()[0].result().unwrap().path().is_some());
    assert!(capture.has(
        Level::Debug,
        Stage::CertificateChain,
        "the signer has no extKeyUsage and \"CN=SEC-06 issuer\" carries one"
    ));
}
