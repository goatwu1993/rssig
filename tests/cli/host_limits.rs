use super::support::*;
#[test]
fn input_and_report_limits_return_ordered_json_failures() {
    for (flag, resource) in [
        ("--max-input-bytes", "input_bytes"),
        ("--max-report-bytes", "report_bytes"),
    ] {
        let out = run_fixture(
            "good-pe64.exe",
            &[
                "verify",
                "--integrity-only",
                "--time",
                "1800000000",
                flag,
                "100",
            ],
        );
        assert_eq!(out.exit_code, 1);
        assert_eq!(out.json["ok"], false);
        let result = &out.json["results"][0];
        assert!(result.get("signatures").is_none());
        assert_eq!(result["error"]["code"], "resource_limit_exceeded");
        assert_eq!(result["error"]["stage"], "input");
        assert_eq!(result["error"]["details"]["resource"], resource);
        assert_eq!(result["error"]["details"]["limit"], 100);
    }
}

#[test]
fn batch_limits_keep_every_result_in_order() {
    let fixture = format!(
        "{}/tests/fixtures/good-pe64.exe",
        env!("CARGO_MANIFEST_DIR")
    );
    let size = std::fs::metadata(&fixture).unwrap().len().to_string();
    let mut output = Vec::new();
    let code = rssig::cli::run(
        [
            "rssig",
            "verify",
            "--integrity-only",
            "--time",
            "1800000000",
            "--max-total-input-bytes",
            &size,
            &fixture,
            &fixture,
        ],
        &mut output,
    )
    .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(code, 1);
    assert_eq!(json["results"].as_array().unwrap().len(), 2);
    assert_eq!(json["results"][0]["ok"], true);
    assert_eq!(
        json["results"][1]["error"]["details"]["resource"],
        "total_input_bytes"
    );
}

#[test]
fn invalid_limits_are_plain_configuration_errors() {
    let path = format!(
        "{}/tests/fixtures/good-pe64.exe",
        env!("CARGO_MANIFEST_DIR")
    );
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let code = rssig::cli::run_with_writers(
        [
            "rssig",
            "verify",
            "--integrity-only",
            "--max-input-bytes",
            "0",
            &path,
        ],
        &mut stdout,
        &mut stderr,
    )
    .unwrap();
    assert_eq!(code, 2);
    assert!(stdout.is_empty());
    assert!(
        String::from_utf8(stderr)
            .unwrap()
            .contains("max-input-bytes")
    );
}

#[test]
fn total_report_limit_preserves_prior_success() {
    let path = format!(
        "{}/tests/fixtures/good-pe64.exe",
        env!("CARGO_MANIFEST_DIR")
    );
    let baseline = run_fixture("good-pe64.exe", INTEGRITY);
    let size = serde_json::to_vec(&baseline.json["results"][0])
        .unwrap()
        .len()
        .to_string();
    let mut output = Vec::new();
    let code = rssig::cli::run(
        [
            "rssig",
            "verify",
            "--integrity-only",
            "--time",
            "1800000000",
            "--max-total-report-bytes",
            &size,
            &path,
            &path,
        ],
        &mut output,
    )
    .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(code, 1);
    assert_eq!(json["results"].as_array().unwrap().len(), 2);
    assert_eq!(json["results"][0]["ok"], true);
    assert_eq!(
        json["results"][1]["error"]["details"]["resource"],
        "total_report_bytes"
    );
}

#[test]
fn sparse_oversized_root_is_a_configuration_failure() {
    let path = std::env::temp_dir().join(format!("rssig-host-limit-root-{}", std::process::id()));
    let file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)
        .unwrap();
    file.set_len(8 * 1024 * 1024 + 1).unwrap();
    let input = format!(
        "{}/tests/fixtures/good-pe64.exe",
        env!("CARGO_MANIFEST_DIR")
    );
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let result = rssig::cli::run_with_writers(
        [
            "rssig",
            "verify",
            "--no-system-roots",
            "--no-revocation",
            "--time",
            "1800000000",
            "--roots",
            path.to_str().unwrap(),
            &input,
        ],
        &mut stdout,
        &mut stderr,
    );
    std::fs::remove_file(path).unwrap();
    assert_eq!(result.unwrap(), 2);
    assert!(stdout.is_empty());
    assert!(
        String::from_utf8(stderr)
            .unwrap()
            .contains("root/CRL input exceeds")
    );
}

#[test]
fn batch_count_is_checked_before_reads() {
    let mut args = vec!["rssig", "verify", "--integrity-only"];
    args.extend(std::iter::repeat_n("does-not-exist", 129));
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    assert_eq!(
        rssig::cli::run_with_writers(args, &mut stdout, &mut stderr).unwrap(),
        2
    );
    assert!(stdout.is_empty());
    assert!(
        String::from_utf8(stderr)
            .unwrap()
            .contains("at most 128 file paths")
    );
}

/// The loaded trust store is bounded by the application, before any file is
/// verified: 64 CRLs load, a 65th is a configuration error. The bundles hold
/// 64 and 65 distinct CRLs.
#[test]
fn the_loaded_trust_store_is_bounded_before_verification() {
    let fixture = |name: &str| format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
    let run = |crls: &str| {
        let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
        let code = rssig::cli::run_with_writers(
            [
                "rssig",
                "verify",
                "--no-system-roots",
                "--roots",
                &fixture("root.der"),
                "--crl",
                &fixture(crls),
                "--time",
                "1800000000",
                &fixture("good-pe64.exe"),
            ],
            &mut stdout,
            &mut stderr,
        )
        .unwrap();
        (code, stdout, String::from_utf8(stderr).unwrap())
    };
    let (code, stdout, stderr) = run("limit-fetch-65-crls.pem");
    assert_eq!(code, 2);
    assert!(stdout.is_empty());
    assert_eq!(stderr, "error: too many loaded roots or CRLs\n");
    // At the bound the store loads and verification runs: a JSON result,
    // whatever its verdict.
    let (code, stdout, stderr) = run("limit-fetch-64-crls.pem");
    assert_ne!(code, 2, "{stderr}");
    assert!(stderr.is_empty());
    let json: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
    assert_eq!(json["command"], "verify");
}

/// LIMIT-006: the roots and CRLs named on the command line are bounded
/// before anything is read: 64 files together, none with a path over 4,096
/// bytes. Both are configuration errors, plain stderr and exit 2.
#[test]
fn root_and_crl_file_counts_and_paths_are_checked_before_reads() {
    let run = |extra: Vec<String>| {
        let mut args = vec![
            "rssig".to_owned(),
            "verify".to_owned(),
            "--no-system-roots".to_owned(),
            "--no-revocation".to_owned(),
            "--time".to_owned(),
            "1800000000".to_owned(),
        ];
        args.extend(extra);
        args.push("does-not-exist".to_owned());
        let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
        let code = rssig::cli::run_with_writers(args, &mut stdout, &mut stderr).unwrap();
        assert!(stdout.is_empty());
        (code, String::from_utf8(stderr).unwrap())
    };
    let mut files = Vec::new();
    for i in 0..33 {
        files.extend(["--roots".to_owned(), format!("no-root-{i}")]);
        files.extend(["--crl".to_owned(), format!("no-crl-{i}")]);
    }
    let (code, stderr) = run(files[..130].to_vec());
    assert_eq!(code, 2);
    assert!(
        stderr.contains("at most 64 root/CRL files are allowed"),
        "{stderr}"
    );
    let (code, stderr) = run(vec!["--roots".to_owned(), "r".repeat(4097)]);
    assert_eq!(code, 2);
    assert!(stderr.contains("must not exceed 4096 bytes"), "{stderr}");
    // At 64 the count passes and the first unreadable file is what fails.
    let (code, stderr) = run(files[..128].to_vec());
    assert_eq!(code, 2);
    assert!(stderr.contains("no-root-0"), "{stderr}");
}
