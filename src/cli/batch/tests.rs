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
        CommandName::Verify,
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
    // A UTF-8 name gets no allowance: the reserve is the fixed one.
    assert_eq!(error["details"]["limit"], FAILURE_REPORT_BYTES);
}

#[test]
fn input_names_are_lossy_text_with_exact_hex() {
    // A UTF-8 name is itself and gets no `file_hex`.
    let name = InputName::new(Path::new("dir/good-é.exe"));
    assert_eq!(name.text, "dir/good-é.exe");
    assert_eq!(name.hex, None);
    assert_eq!(name.extra_bytes(), 0);
    assert_eq!(name.failure_allowance(true), 0);
    let mut value = serde_json::json!({"file": "dir/good-é.exe"});
    name.annotate(&mut value);
    assert_eq!(value, serde_json::json!({"file": "dir/good-é.exe"}));
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        let path = Path::new(std::ffi::OsStr::from_bytes(b"a\xff\xfeb/\xc3"));
        let name = InputName::new(path);
        assert_eq!(name.text, "a\u{fffd}\u{fffd}b/\u{fffd}");
        assert_eq!(name.hex.as_deref(), Some("61fffe622fc3"));
        // `extra_bytes` is exactly what `annotate` adds to compact JSON.
        let failure = FileFailure {
            file: PathBuf::from(&name.text),
            ok: false,
            error: name.detail(VerificationError::new(
                ErrorCode::ReadFailed,
                Stage::Input,
                "reading",
            )),
        };
        let mut value = serde_json::to_value(&failure).unwrap();
        let before = serde_json::to_vec(&value).unwrap().len();
        name.annotate(&mut value);
        assert_eq!(
            serde_json::to_vec(&value).unwrap().len(),
            before + name.extra_bytes()
        );
        assert_eq!(value["file_hex"], "61fffe622fc3");
        assert_eq!(value["error"]["details"]["file"], name.text.as_str());
        assert_eq!(value["error"]["details"]["file_hex"], "61fffe622fc3");
    }
}

/// A report whose `Unserializable` form fails to serialize, as no domain
/// report does, to reach the paths that guard against one.
enum Report {
    Unserializable,
    Failure(FileFailure),
    /// Carries the failure it refuses to serialize.
    RefusedFailure(#[allow(dead_code)] FileFailure),
}
impl Serialize for Report {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Unserializable => Err(serde::ser::Error::custom("refused")),
            Self::Failure(failure) => failure.serialize(serializer),
            Self::RefusedFailure(_) => Err(serde::ser::Error::custom(format!(
                "refused failure{}",
                "é".repeat(100_000)
            ))),
        }
    }
}

#[test]
fn a_result_that_does_not_serialize_is_that_files_internal_error() {
    let limits = super::super::limits::Limits {
        max_input_bytes: 4096,
        max_total_input_bytes: 1 << 20,
        max_report_bytes: 1 << 20,
        max_total_report_bytes: 1 << 20,
    };
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/good-pe64.exe");
    let (json, code) = execute(
        CommandName::Verify,
        vec![path.clone(), path],
        &limits,
        |_, _| Ok(()),
        |_, ()| Report::Unserializable,
        Report::Failure,
    )
    .unwrap();
    assert_eq!(code, 1);
    for result in json["results"].as_array().unwrap() {
        assert_eq!(result["error"]["code"], "internal_error");
        assert!(
            result["error"]["message"]
                .as_str()
                .unwrap()
                .contains("refused")
        );
    }
    // Not mistaken for a report over the host limit.
    assert!(
        json["results"][0]["error"]["details"]
            .get("resource")
            .is_none()
    );
}

/// A path `validate_paths` accepts at its longest, 4096 bytes, of
/// components of 254 bytes (255 with the separator): 0xFF (never UTF-8, 3 bytes of U+FFFD) then
/// `fill` (0x01 is valid UTF-8 that JSON escapes to 6 bytes, `\u0001`).
#[cfg(unix)]
fn longest_non_utf8_path(fill: u8) -> PathBuf {
    use std::os::unix::ffi::OsStrExt;
    let mut bytes = Vec::new();
    while bytes.len() < 4096 {
        bytes.extend_from_slice(b"/\xff");
        let room = (4096 - bytes.len()).min(253);
        bytes.extend(std::iter::repeat_n(fill, room));
    }
    bytes.truncate(4096);
    let path = PathBuf::from(std::ffi::OsStr::from_bytes(&bytes));
    assert!(path.to_str().is_none());
    assert!(super::super::limits::validate_paths(std::slice::from_ref(&path), 1).is_ok());
    path
}

#[cfg(unix)]
#[test]
fn a_read_failed_result_for_the_longest_name_fits_its_budget() {
    let limits = super::super::limits::Limits {
        max_input_bytes: 4096,
        max_total_input_bytes: 4096,
        max_report_bytes: 100,
        max_total_report_bytes: 100,
    };
    for fill in [0xff, 0x01, b'"'] {
        let path = longest_non_utf8_path(fill);
        let name = InputName::new(&path);
        // The documented formula: escaped `file` plus `file_hex`, twice
        // for `read_failed`.
        let text = serde_json::to_vec(&name.text).unwrap().len();
        assert_eq!(
            name.failure_allowance(true),
            2 * (text + name.extra_bytes())
        );
        assert_eq!(name.failure_allowance(false), text + name.extra_bytes());
        let (json, code) = execute::<(), _>(
            CommandName::Verify,
            vec![path],
            &limits,
            |_, _| Ok(()),
            |_, ()| serde_json::json!({"ok": true}),
            |failure| serde_json::to_value(failure).unwrap(),
        )
        .unwrap();
        assert_eq!(code, 1);
        let result = &json["results"][0];
        // Missing (ENOENT) or, with the terminating NUL, over PATH_MAX
        // (ENAMETOOLONG): either way the read's own failure, not the budget's.
        assert_eq!(result["error"]["code"], "read_failed", "{fill:#x}");
        assert_eq!(result["file_hex"].as_str().unwrap().len(), 8192);
        assert!(
            serde_json::to_vec(result).unwrap().len()
                <= FAILURE_REPORT_BYTES + name.failure_allowance(true),
            "{fill:#x}"
        );
    }
}

// Linux only: macOS refuses to create a file whose name is not UTF-8.
#[cfg(target_os = "linux")]
#[test]
fn a_report_limit_counts_file_hex_in_used() {
    use std::os::unix::ffi::OsStrExt;
    struct Scratch(PathBuf);
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let scratch =
        Scratch(std::env::temp_dir().join(format!("rssig-hex-used-{}", std::process::id())));
    let directory = &scratch.0;
    let _ = std::fs::remove_dir_all(directory);
    std::fs::create_dir_all(directory).unwrap();
    let path = directory.join(std::ffi::OsStr::from_bytes(b"\xff\xff\xff\xff.bin"));
    // A filesystem that refuses such names (ZFS `utf8only`) cannot hold
    // this input: that is the setup's failure, not the CLI's.
    if let Err(error) = std::fs::write(&path, b"x") {
        assert_eq!(error.raw_os_error(), Some(libc::EILSEQ), "{error}");
        eprintln!("skipped: the temporary directory refuses names that are not UTF-8");
        return;
    }
    let extra = InputName::new(&path).extra_bytes();
    assert!(extra > 0);
    // Every chunk is one byte ("1" or ","), so without `extra` in `used`
    // the refused report's `used + requested` would be within `limit`.
    let many = || serde_json::json!(vec![1u8; 100_000]);
    let run = |fail: bool, cap: usize| {
        let limits = super::super::limits::Limits {
            max_input_bytes: 4096,
            max_total_input_bytes: 4096,
            max_report_bytes: cap,
            max_total_report_bytes: cap,
        };
        execute(
            CommandName::Verify,
            vec![path.clone()],
            &limits,
            |_, _| {
                if fail {
                    Err(
                        VerificationError::new(ErrorCode::InvalidSignature, Stage::Cms, "bad")
                            .detail("evidence", many()),
                    )
                } else {
                    Ok(())
                }
            },
            |_, ()| many(),
            |failure| serde_json::to_value(failure).unwrap(),
        )
        .unwrap()
        .0
    };
    // A cap below `file_hex` alone: `used` never passes `limit`.
    let json = run(false, extra - 1);
    let details = &json["results"][0]["error"]["details"];
    assert_eq!(details["resource"], "report_bytes");
    assert_eq!(details["limit"], extra - 1);
    assert!(details["used"].as_u64().unwrap() <= details["limit"].as_u64().unwrap());
    for (fail, resource) in [(false, "report_bytes"), (true, "failure_report_bytes")] {
        let json = run(fail, 1000);
        let details = &json["results"][0]["error"]["details"];
        assert_eq!(details["resource"], resource);
        let (limit, used, requested) = (
            details["limit"].as_u64().unwrap(),
            details["used"].as_u64().unwrap(),
            details["requested"].as_u64().unwrap(),
        );
        assert!(used + requested > limit, "{resource}: {details}");
    }
}

#[test]
fn a_failure_report_that_does_not_serialize_keeps_the_document() {
    let limits = super::super::limits::Limits {
        max_input_bytes: 4096,
        max_total_input_bytes: 1 << 20,
        max_report_bytes: 1 << 20,
        max_total_report_bytes: 1 << 20,
    };
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/good-pe64.exe");
    let (json, code) = execute::<(), _>(
        CommandName::Verify,
        vec![path.clone(), path.clone()],
        &limits,
        |_, _| {
            Err(VerificationError::new(
                ErrorCode::InvalidSignature,
                Stage::Cms,
                "bad",
            ))
        },
        |_, ()| Report::Unserializable,
        Report::RefusedFailure,
    )
    .unwrap();
    assert_eq!(code, 1);
    let results = json["results"].as_array().unwrap();
    assert_eq!(results.len(), 2);
    for result in results {
        assert_eq!(result["ok"], false);
        assert_eq!(result["file"], path.to_str().unwrap());
        assert_eq!(result["error"]["code"], "internal_error");
        assert!(
            result["error"]["message"]
                .as_str()
                .unwrap()
                .contains("refused failure")
        );
        // The verdict it replaced, and a bounded message.
        assert_eq!(
            result["error"]["details"]["original_code"],
            "invalid_signature"
        );
        assert_eq!(result["error"]["details"]["original_stage"], "cms");
        assert!(result["error"]["message"].as_str().unwrap().len() <= 1100);
    }
    // The root problem is the one the first result reports.
    assert_eq!(json["type"], results[0]["error"]["type"]);
}

#[test]
fn a_read_failure_reports_os_error_only_when_there_is_one() {
    let name = InputName::new(Path::new("input.exe"));
    // `read_stream` refuses a reader that overclaims with an error that has
    // no OS error, like an input refused as not a regular file (LIB-T022).
    struct Overclaiming;
    impl std::io::Read for Overclaiming {
        fn read(&mut self, bytes: &mut [u8]) -> std::io::Result<usize> {
            Ok(bytes.len() + 1)
        }
    }
    let without = super::super::limits::read_stream(Overclaiming, 17).unwrap_err();
    assert_eq!(without.raw_os_error(), None, "{without}");
    let error = read_failure(&name, &without);
    assert_eq!(error.code, ErrorCode::ReadFailed);
    assert_eq!(error.details.get("io_kind"), Some(&Value::from("other")));
    assert!(
        !error.details.contains_key("os_error"),
        "{:?}",
        error.details
    );
    let with = std::io::Error::from_raw_os_error(libc::ENOENT);
    let error = read_failure(&name, &with);
    assert_eq!(
        error.details.get("os_error"),
        Some(&Value::from(libc::ENOENT))
    );
}
