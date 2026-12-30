//! A logger injected into the in-process CLI never alters streams or results.
use rssig::cli::{self, Host};
use rssig_engine::{
    domain::Stage,
    log::{Level, Logger, Record},
};
use std::{path::Path, sync::Mutex};

#[derive(Default)]
struct Capture(Mutex<Vec<(Level, Stage, String)>>);
impl Logger for Capture {
    fn log(&self, record: &Record<'_>) {
        self.0
            .lock()
            .unwrap()
            .push((record.level, record.stage, record.message.to_string()));
    }
}
impl Capture {
    fn has(&self, level: Level, stage: Stage, fragment: &str) -> bool {
        self.0
            .lock()
            .unwrap()
            .iter()
            .any(|(l, s, message)| *l == level && *s == stage && message.contains(fragment))
    }
}

fn fixture(name: &str) -> String {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
        .to_str()
        .unwrap()
        .into()
}

#[test]
fn cli_logger_leaves_streams_and_exit_codes_unchanged() {
    for (file, exit) in [("good-pe64.exe", 0), ("bad-image-digest.exe", 1)] {
        let input = fixture(file);
        let args = [
            "rssig",
            "verify",
            "--integrity-only",
            "--time",
            "1800000000",
            &input,
        ];
        let (mut plain, mut plain_err) = (Vec::new(), Vec::new());
        assert_eq!(
            cli::run_with_writers(args, &mut plain, &mut plain_err).unwrap(),
            exit
        );
        let capture = Capture::default();
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = cli::run_with_host(args, &mut out, &mut err, Host::new().with_logger(&capture))
            .unwrap();
        assert_eq!(code, exit);
        assert_eq!(out, plain);
        assert!(err.is_empty() && plain_err.is_empty());
        serde_json::from_slice::<serde_json::Value>(&out).expect("exactly one JSON document");
        assert!(capture.has(Level::Debug, Stage::Input, file));
        assert!(capture.has(Level::Warn, Stage::Configuration, "integrity-only"));
        assert_eq!(
            capture.has(Level::Info, Stage::Cms, "signer verified"),
            exit == 0
        );
    }
}

#[test]
fn cli_logger_is_not_used_for_argument_errors_or_parse() {
    struct Never;
    impl Logger for Never {
        fn log(&self, record: &Record<'_>) {
            panic!("unexpected record: {}", record.message);
        }
    }
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = cli::run_with_host(
        ["rssig", "verify"],
        &mut out,
        &mut err,
        Host::new().with_logger(&Never),
    )
    .unwrap();
    assert_eq!(code, 2);
    assert!(out.is_empty() && !err.is_empty());

    let input = fixture("good-pe64.exe");
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = cli::run_with_host(
        ["rssig", "parse", &input],
        &mut out,
        &mut err,
        Host::new().with_logger(&Never),
    )
    .unwrap();
    assert_eq!(code, 0);
    assert!(err.is_empty());
}

#[test]
fn cli_logger_and_crl_source_combine_and_log_each_request() {
    struct Source(Vec<u8>);
    impl rssig_engine::retrieval::CrlSource for Source {
        fn crls(
            &mut self,
            request: &rssig_engine::retrieval::CrlRequest<'_>,
        ) -> Result<rssig_engine::retrieval::CrlResponse, rssig_engine::retrieval::CrlSourceError>
        {
            Ok(rssig_engine::retrieval::fetch_each(
                request,
                |_url, _max_bytes| Ok(rssig_engine::retrieval::SourcedCrl::new(self.0.clone())),
            ))
        }
    }
    let (input, root) = (fixture("good-crl-discovery.exe"), fixture("root.der"));
    let args = [
        "rssig",
        "verify",
        "--no-system-roots",
        "--roots",
        &root,
        "--time",
        "1800000000",
        "--fetch-crls",
        &input,
    ];
    for (crl, exit) in [("good.crl", 0), ("revoked.crl", 1)] {
        let bytes = std::fs::read(fixture(crl)).unwrap();
        let (mut plain, mut plain_err) = (Vec::new(), Vec::new());
        cli::run_with_crl_source(args, &mut plain, &mut plain_err, &mut Source(bytes.clone()))
            .unwrap();
        let capture = Capture::default();
        let mut source = Source(bytes);
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = cli::run_with_host(
            args,
            &mut out,
            &mut err,
            Host::new()
                .with_crl_source(&mut source)
                .with_logger(&capture),
        )
        .unwrap();
        assert_eq!(code, exit);
        assert_eq!(out, plain);
        assert!(err.is_empty());
        assert!(capture.has(
            Level::Info,
            Stage::Revocation,
            "http://crl.example.invalid/test.crl"
        ));
        assert!(capture.has(Level::Debug, Stage::Revocation, "not yet authenticated"));
        assert_eq!(
            capture.has(Level::Warn, Stage::Revocation, "verification failed"),
            exit == 1
        );
    }
}

#[test]
fn an_ignored_crl_listing_is_logged_and_the_result_is_unchanged() {
    // An older, still valid CRL lists the signer; the newer good.crl decides.
    let (input, root) = (fixture("good-pe64.exe"), fixture("root.der"));
    let (good, superseded) = (
        fixture("good.crl"),
        fixture("crl-root-superseded-revoked.crl"),
    );
    let args = [
        "rssig",
        "verify",
        "--no-system-roots",
        "--roots",
        &root,
        "--crl",
        &good,
        "--crl",
        &superseded,
        "--time",
        "1800000000",
        &input,
    ];
    let (mut plain, mut plain_err) = (Vec::new(), Vec::new());
    assert_eq!(
        cli::run_with_writers(args, &mut plain, &mut plain_err).unwrap(),
        0
    );
    let capture = Capture::default();
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code =
        cli::run_with_host(args, &mut out, &mut err, Host::new().with_logger(&capture)).unwrap();
    assert_eq!(code, 0);
    assert_eq!(out, plain);
    assert!(err.is_empty());
    assert!(capture.has(Level::Warn, Stage::Revocation, "not counted"));
    assert!(!capture.has(Level::Warn, Stage::Revocation, "releases"));
}

/// CRL-016 (CRL-T078): a listing released by removeFromCRL in the CRL that
/// alone decides is logged, never dropped silently, and the result is good.
#[test]
fn a_remove_from_crl_listing_released_alone_is_logged() {
    let (input, root, crl) = (
        fixture("good-pe64.exe"),
        fixture("root.der"),
        fixture("crl-root-remove-from-crl.crl"),
    );
    let args = [
        "rssig",
        "verify",
        "--no-system-roots",
        "--roots",
        &root,
        "--crl",
        &crl,
        "--time",
        "1800000000",
        &input,
    ];
    let capture = Capture::default();
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code =
        cli::run_with_host(args, &mut out, &mut err, Host::new().with_logger(&capture)).unwrap();
    assert_eq!(code, 0);
    assert!(err.is_empty());
    assert!(capture.has(Level::Warn, Stage::Revocation, "which releases it"));
    // The deciding CRL's own listing is not reported as one that did not count.
    assert!(!capture.has(Level::Warn, Stage::Revocation, "not counted"));
}

/// CRL-007: how many CRLs another certified key of a certificate's issuer
/// signed is logged for the certificate that has one, and for no other.
#[test]
fn a_crl_of_another_key_of_the_issuer_is_logged() {
    let [input, root, root_crl, separate] = [
        "good-crl-signers.exe",
        "crl-signer-root.der",
        "crl-signer-root.crl",
        "crl-signer-separate.crl",
    ]
    .map(fixture);
    let args = [
        "rssig",
        "verify",
        "--no-system-roots",
        "--roots",
        &root,
        "--crl",
        &root_crl,
        "--crl",
        &separate,
        "--time",
        "1800000000",
        &input,
    ];
    let capture = Capture::default();
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code =
        cli::run_with_host(args, &mut out, &mut err, Host::new().with_logger(&capture)).unwrap();
    assert_eq!(code, 0);
    let logged = |count: &str| {
        let message = format!("another certified key of its issuer signed: {count}");
        capture.has(Level::Debug, Stage::Revocation, &message)
    };
    assert!(logged("1"));
    assert!(!logged("0"));
}

#[test]
fn cli_logger_records_a_candidate_path_rejected_for_a_malformed_extension() {
    // PATH-013 with PATH-009: the malformed duplicate is offered first and
    // rejected by the path callback before the valid issuer is chosen.
    let (input, root) = (
        fixture("good-path-ca-malformed-first.exe"),
        fixture("path-root.der"),
    );
    let crls = ["path-root.crl", "path-issuer.crl"].map(fixture);
    let args = [
        "rssig",
        "verify",
        "--no-system-roots",
        "--roots",
        &root,
        "--time",
        "1800000000",
        "--crl",
        &crls[0],
        "--crl",
        &crls[1],
        &input,
    ];
    let capture = Capture::default();
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code =
        cli::run_with_host(args, &mut out, &mut err, Host::new().with_logger(&capture)).unwrap();
    assert_eq!(code, 0, "{}", String::from_utf8_lossy(&out));
    assert!(capture.has(
        Level::Debug,
        Stage::CertificateChain,
        "extension 2.5.29.14 that does not decode"
    ));
}

#[test]
fn cli_logger_records_a_candidate_path_rejected_for_a_repeated_extension() {
    // PATH-014 with PATH-009: the repeating candidate is offered first and
    // rejected by the path callback before the valid issuer is chosen.
    let (input, root) = (
        fixture("good-path-ca-repeated-first.exe"),
        fixture("path-root.der"),
    );
    let crls = ["path-root.crl", "path-issuer.crl"].map(fixture);
    let args = [
        "rssig",
        "verify",
        "--no-system-roots",
        "--roots",
        &root,
        "--time",
        "1800000000",
        "--crl",
        &crls[0],
        "--crl",
        &crls[1],
        &input,
    ];
    let capture = Capture::default();
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code =
        cli::run_with_host(args, &mut out, &mut err, Host::new().with_logger(&capture)).unwrap();
    assert_eq!(code, 0, "{}", String::from_utf8_lossy(&out));
    assert!(capture.has(
        Level::Debug,
        Stage::CertificateChain,
        "repeats extension 2.5.29.14"
    ));
}

/// TIME-016 (TIME-T012): a timestamped signer's listing dated after the
/// signing time, for a reason that states no compromise, is logged when it
/// is discounted, never dropped silently, and the result is good.
#[test]
fn time_016_a_listing_after_the_signing_time_is_logged() {
    let (input, root, crl) = (
        fixture("time-expired-timestamped.exe"),
        fixture("root.der"),
        fixture("time-root-revoked-leaf-superseded-after.crl"),
    );
    let args = [
        "rssig",
        "verify",
        "--no-system-roots",
        "--roots",
        &root,
        "--crl",
        &crl,
        "--time",
        "1800000000",
        &input,
    ];
    let capture = Capture::default();
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code =
        cli::run_with_host(args, &mut out, &mut err, Host::new().with_logger(&capture)).unwrap();
    assert_eq!(code, 0);
    assert!(err.is_empty());
    assert!(capture.has(
        Level::Warn,
        Stage::Revocation,
        "after the signing time; a timestamped signer revoked later"
    ));
    assert!(!capture.has(Level::Warn, Stage::Revocation, "not counted"));
}

/// TIME-016 and TIME-017 (TSA-T013): a TSA's listing dated after its token's
/// time, for a reason RFC 3161 section 4 keeps, is logged as the TSA's
/// when it is discounted, and the result is good.
#[test]
fn time_017_a_tsa_listing_after_its_token_time_is_logged() {
    let (input, root, crl) = (
        fixture("time-expired-timestamped.exe"),
        fixture("root.der"),
        fixture("time-root-revoked-tsa-superseded-after.crl"),
    );
    let args = [
        "rssig",
        "verify",
        "--no-system-roots",
        "--roots",
        &root,
        "--crl",
        &crl,
        "--time",
        "1800000000",
        &input,
    ];
    let capture = Capture::default();
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code =
        cli::run_with_host(args, &mut out, &mut err, Host::new().with_logger(&capture)).unwrap();
    assert_eq!(code, 0);
    assert!(err.is_empty());
    assert!(capture.has(
        Level::Warn,
        Stage::Revocation,
        "after its token's time; a TSA revoked later for a reason RFC 3161 section 4 keeps \
         earlier tokens valid for is not revoked (TIME-015, TIME-017)"
    ));
    assert!(!capture.has(
        Level::Warn,
        Stage::Revocation,
        "a timestamped signer revoked later"
    ));
}

/// TIME-016 and TIME-017 (TSA-T013): a second CRL as new as the deciding one
/// that lists the TSA after its token's time, for another reason that states
/// no compromise, is logged as discounted alike, with the TSA's time.
#[test]
fn time_017_a_second_tsa_listing_after_its_token_time_is_logged() {
    let (input, root, superseded, cessation) = (
        fixture("time-expired-timestamped.exe"),
        fixture("root.der"),
        fixture("time-root-revoked-tsa-superseded-after.crl"),
        fixture("time-root-revoked-tsa-cessation-after.crl"),
    );
    let args = [
        "rssig",
        "verify",
        "--no-system-roots",
        "--roots",
        &root,
        "--crl",
        &superseded,
        "--crl",
        &cessation,
        "--time",
        "1800000000",
        &input,
    ];
    let capture = Capture::default();
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code =
        cli::run_with_host(args, &mut out, &mut err, Host::new().with_logger(&capture)).unwrap();
    assert_eq!(code, 0);
    assert!(err.is_empty());
    assert!(capture.has(
        Level::Warn,
        Stage::Revocation,
        "is also listed after its token's time, for a reason RFC 3161 section 4 keeps earlier \
         tokens valid for, by 1 other CRL(s) as new as the deciding one; discounted alike \
         (TIME-015, TIME-017)"
    ));
    assert!(!capture.has(Level::Warn, Stage::Revocation, "signing time"));
}
