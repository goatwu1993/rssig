//! Tests of the batch layer. Tests are not packaged (Cargo.toml `include`),
//! so they may read the repository's docs.
use super::*;

#[test]
fn io_kind_names_cover_the_listed_kinds_and_the_catch_all() {
    let expected = [
        (ErrorKind::NotFound, "not_found"),
        (ErrorKind::PermissionDenied, "permission_denied"),
        (ErrorKind::IsADirectory, "is_a_directory"),
        (ErrorKind::NotADirectory, "not_a_directory"),
        (ErrorKind::InvalidFilename, "invalid_filename"),
        (ErrorKind::InvalidInput, "invalid_input"),
        (ErrorKind::ResourceBusy, "resource_busy"),
        (ErrorKind::TimedOut, "timed_out"),
        (
            ErrorKind::StaleNetworkFileHandle,
            "stale_network_file_handle",
        ),
        (ErrorKind::OutOfMemory, "out_of_memory"),
    ];
    assert_eq!(IO_KINDS, expected);
    for (kind, name) in expected {
        assert_eq!(io_kind_name(kind), name);
    }
    // Outside the vocabulary: `Other`, a stable kind not listed, and an
    // unstable one (`EIO` is `Uncategorized`).
    for kind in [
        ErrorKind::Other,
        ErrorKind::UnexpectedEof,
        ErrorKind::BrokenPipe,
        ErrorKind::WouldBlock,
    ] {
        assert_eq!(io_kind_name(kind), IO_KIND_OTHER, "{kind:?}");
    }
    // The errors docs/problems.md names as `other`.
    #[cfg(unix)]
    for errno in [
        libc::EIO,
        libc::ELOOP,
        libc::EMFILE,
        libc::ENXIO,
        libc::EOPNOTSUPP,
    ] {
        let kind = std::io::Error::from_raw_os_error(errno).kind();
        assert_eq!(io_kind_name(kind), IO_KIND_OTHER, "{errno}: {kind:?}");
    }
}

#[test]
fn io_kind_names_are_distinct_snake_case_and_documented() {
    let problems = include_str!("../../../docs/problems.md");
    let row = problems
        .lines()
        .find(|line| line.contains(r#"<a id="read_failed"></a>"#))
        .expect("docs/problems.md has a read_failed row");
    let names: Vec<&str> = IO_KINDS
        .iter()
        .map(|(_, name)| *name)
        .chain([IO_KIND_OTHER])
        .collect();
    for (index, name) in names.iter().enumerate() {
        assert!(!names[..index].contains(name), "{name} repeats");
        assert!(
            name.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'),
            "{name} is not snake case"
        );
        assert!(row.contains(&format!("`{name}`")), "{name} undocumented");
    }
    // The row's definition lists no name the code does not write.
    let documented: Vec<&str> = row
        .split("`details.io_kind`")
        .nth(1)
        .expect("the row defines details.io_kind")
        .split("never Rust `Debug` text")
        .next()
        .unwrap()
        .split('`')
        .skip(1)
        .step_by(2)
        // Every backticked token but the Rust path it maps from is a name,
        // so a misspelt one (`would-block`) fails the comparison below.
        .filter(|token| *token != "std::io::ErrorKind")
        .collect();
    assert_eq!(documented, names);
}

#[test]
fn failure_evidence_is_bounded_too() {
    let limits = super::super::limits::Limits {
        max_input_bytes: 4096,
        max_total_input_bytes: 4096,
        max_report_bytes: 100,
        max_total_report_bytes: 100,
    };
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/good-pe64.exe");
    let (json, code) = execute::<(), _>(
        "verify",
        vec![path],
        &limits,
        |_, _| {
            Err(
                VerificationError::new(ErrorCode::InvalidSignature, Stage::Cms, "bad signature")
                    .detail("large_evidence", "x".repeat(100_000)),
            )
        },
        |_, _| serde_json::json!({"ok": true}),
        |failure| serde_json::to_value(failure).unwrap(),
    )
    .unwrap();
    assert_eq!(code, 1);
    assert!(serde_json::to_vec(&json).unwrap().len() < 4096);
    let error = &json["results"][0]["error"];
    assert_eq!(error["details"]["resource"], "failure_report_bytes");
    assert_eq!(error["details"]["original_code"], "invalid_signature");
}
