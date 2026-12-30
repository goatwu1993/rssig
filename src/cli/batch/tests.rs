//! Tests of the batch layer. Tests are not packaged (Cargo.toml `include`),
//! so they may read the repository's docs.
use super::*;

/// LIMIT-007: a failure result's own reserve is 64 KiB of compact JSON.
#[test]
fn the_failure_reserve_is_64_kib() {
    assert_eq!(FAILURE_REPORT_BYTES, 64 * 1024);
}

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

/// What a verification that rejected a file for `error` answers: the
/// error, the policy it judged in, the signature that failed with it, and
/// the file's warnings.
fn rejected(error: VerificationError) -> Refused {
    let error = serde_json::to_value(error).unwrap();
    let answer = serde_json::json!({
        "error": error,
        "policy": {
            "signatures": "all",
            "trust": "none",
            "revocation": "none",
            "validation_time": 1_800_000_000,
            "require_critical_tsa_eku": false,
            "allow_countersignature_content_type": false,
        },
        "signatures": [
            {"verified": false, "nested_depth": 0, "error": error, "warnings": []},
        ],
        "warnings": [{"code": "trust_not_checked"}, {"code": "revocation_not_checked"}],
    });
    Refused::Rejected(Box::new(serde_json::from_value(answer).unwrap()))
}

/// The members a rejected file's result has beside `error`, of what its
/// verification answered.
const ANSWERED: [&str; 3] = ["policy", "signatures", "warnings"];

/// A failure over its reserve is replaced by the limit's error, whether an
/// error alone or a verification's answer made it, and holds `error` alone.
#[test]
fn failure_evidence_is_bounded_too() {
    let limits = super::super::limits::Limits {
        max_input_bytes: 4096,
        max_total_input_bytes: 4096,
        max_report_bytes: 100,
        max_total_report_bytes: 100,
    };
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/good-pe64.exe");
    for refuse in [Refused::Error, rejected] {
        let (json, code) = execute::<(), _, _>(
            CommandName::Verify,
            vec![path.clone()],
            &limits,
            |_, _| {
                Err(refuse(
                    VerificationError::new(
                        ErrorCode::InvalidSignature,
                        Stage::Cms,
                        "bad signature",
                    )
                    .detail("large_evidence", "x".repeat(100_000)),
                ))
            },
            |_, _, _| serde_json::json!({"ok": true}),
            |failure| serde_json::to_value(failure).unwrap(),
        )
        .unwrap();
        assert_eq!(code, 1);
        assert!(serde_json::to_vec(&json).unwrap().len() < 4096);
        let result = &json["results"][0];
        let error = &result["error"];
        assert_eq!(error["details"]["resource"], "failure_report_bytes");
        assert_eq!(error["details"]["original_code"], "invalid_signature");
        // A UTF-8 name gets no allowance: the reserve is the fixed one.
        assert_eq!(error["details"]["limit"], FAILURE_REPORT_BYTES);
        for member in ANSWERED {
            assert!(result.get(member).is_none(), "{member}: {result}");
        }
    }
}

/// LIMIT-005, LIMIT-007: a refusal names the limit that was met. A file over
/// `max_input_bytes` with the whole total still free is refused for
/// `input_bytes`; a second report that fits one file's limit and not what the
/// first left of the total is refused for `total_report_bytes`, and `used`
/// counts the first report and the part of the second that was written.
#[test]
fn a_refusal_names_the_limit_that_was_met_and_counts_what_was_used() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/good-pe64.exe");
    let report = || serde_json::json!({"ok": true, "pad": "x".repeat(40)});
    let size = serde_json::to_vec(&report()).unwrap().len();
    let run = |limits: super::super::limits::Limits| {
        execute(
            CommandName::Verify,
            vec![path.clone(), path.clone()],
            &limits,
            |_, _| Ok::<_, VerificationError>(()),
            |_, _, ()| report(),
            |failure| serde_json::to_value(failure).unwrap(),
        )
        .unwrap()
        .0
    };
    let json = run(super::super::limits::Limits {
        max_input_bytes: 16,
        max_total_input_bytes: 16,
        max_report_bytes: 1 << 20,
        max_total_report_bytes: 1 << 20,
    });
    let details = &json["results"][0]["error"]["details"];
    assert_eq!(details["resource"], "input_bytes", "{details}");
    assert_eq!(details["limit"], 16, "{details}");
    let total = 2 * size - 1;
    let json = run(super::super::limits::Limits {
        max_input_bytes: 1 << 20,
        max_total_input_bytes: 1 << 21,
        max_report_bytes: 1 << 20,
        max_total_report_bytes: total,
    });
    assert_eq!(json["results"][0], report());
    let details = &json["results"][1]["error"]["details"];
    assert_eq!(details["resource"], "total_report_bytes", "{details}");
    let (used, requested) = (
        details["used"].as_u64().unwrap() as usize,
        details["requested"].as_u64().unwrap() as usize,
    );
    assert_eq!(details["limit"], total, "{details}");
    assert!(used > size, "{details}");
    assert!(used <= total && used + requested > total, "{details}");
}

/// LIMIT-T043: a file a verification rejected is written with the `policy`
/// and the `warnings` its verification answered beside `error`, and with
/// the `signatures` when the error is a signature's; a failure with no
/// verification behind it has `error` alone.
#[test]
fn a_rejected_file_is_written_with_what_its_verification_answered() {
    let limits = super::super::limits::Limits {
        max_input_bytes: 1 << 20,
        max_total_input_bytes: 1 << 20,
        max_report_bytes: 1 << 20,
        max_total_report_bytes: 1 << 20,
    };
    let fixtures = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let options = rssig_engine::VerifyOptions::integrity_only(1_800_000_000);
    let verify = |bytes: &[u8]| rssig_engine::verify(bytes, &options).map(|_| ());
    let (json, code) = execute(
        CommandName::Verify,
        vec![
            fixtures.join("bad-nested-signature.exe"),
            fixtures.join("unsupported-format.mof"),
            fixtures.join("no-such-file.exe"),
        ],
        &limits,
        |_, bytes| {
            verify(bytes).map_err(|rejection| Refused::Rejected(Box::new(rejection.answer())))
        },
        |_, _, ()| serde_json::json!({"ok": true}),
        |failure| serde_json::to_value(failure).unwrap(),
    )
    .unwrap();
    assert_eq!(code, 1);
    let results = json["results"].as_array().unwrap();
    assert_eq!(results.len(), 3);
    let answered = |name: &str| {
        let bytes = std::fs::read(fixtures.join(name)).unwrap();
        serde_json::to_value(verify(&bytes).unwrap_err().answer()).unwrap()
    };

    // A signature's error: every signature walked, the verified one bare.
    let (result, answer) = (&results[0], answered("bad-nested-signature.exe"));
    assert_eq!(result["ok"], false);
    assert_eq!(result["error"]["code"], "invalid_signature");
    for member in ["error", "policy", "signatures", "warnings"] {
        assert!(!answer[member].is_null(), "{member}");
        assert_eq!(result[member], answer[member], "{member}");
    }
    assert_eq!(result["policy"]["signatures"], "all");
    assert_eq!(result["policy"]["trust"], "none");
    assert_eq!(
        result["signatures"][0],
        serde_json::json!({"verified": true, "nested_depth": 0})
    );
    assert_eq!(result["signatures"][1]["verified"], false);
    assert_eq!(result["signatures"][1]["error"], result["error"]);
    assert_eq!(
        result["warnings"],
        serde_json::json!([{"code": "trust_not_checked"}, {"code": "revocation_not_checked"}])
    );
    for member in ["signature_policy", "signature_outcomes"] {
        assert!(result["error"].get(member).is_none(), "{member}");
    }

    // The file's own error: no signature was walked, so none is listed.
    let (result, answer) = (&results[1], answered("unsupported-format.mof"));
    assert_eq!(result["error"]["code"], "unsupported_format");
    for member in ["error", "policy", "warnings"] {
        assert!(!answer[member].is_null(), "{member}");
        assert_eq!(result[member], answer[member], "{member}");
    }
    assert!(result.get("signatures").is_none(), "{result}");

    // No verification: `error` alone.
    let result = &results[2];
    assert_eq!(result["error"]["code"], "read_failed");
    for member in ANSWERED {
        assert!(result.get(member).is_none(), "{member}: {result}");
    }
}

#[test]
fn input_names_are_lossy_text_with_exact_hex() {
    // A UTF-8 name is itself and gets no `file_hex`.
    let name = InputName::new(Path::new("dir/good-é.exe"));
    assert_eq!(name.text, "dir/good-é.exe");
    assert_eq!(name.hex, None);
    assert_eq!(name.extra_bytes(), 0);
    assert_eq!(name.failure_allowance(true), 0);
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        let path = Path::new(std::ffi::OsStr::from_bytes(b"a\xff\xfeb/\xc3"));
        let name = InputName::new(path);
        assert_eq!(name.text, "a\u{fffd}\u{fffd}b/\u{fffd}");
        assert_eq!(name.hex.as_deref(), Some("61fffe622fc3"));
        // `extra_bytes` is exactly what the `file_hex` field adds to compact JSON.
        let mut failure = FileFailure::new(
            PathBuf::from(&name.text),
            name.detail(VerificationError::new(
                ErrorCode::ReadFailed,
                Stage::Input,
                "reading",
            )),
        );
        let before = serde_json::to_vec(&failure).unwrap().len();
        failure.file_hex = name.hex.clone();
        let value = serde_json::to_value(&failure).unwrap();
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
        |_, _| Ok::<_, VerificationError>(()),
        |_, _, ()| Report::Unserializable,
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
        let (json, code) = execute::<(), _, VerificationError>(
            CommandName::Verify,
            vec![path],
            &limits,
            |_, _| Ok(()),
            |_, _, ()| serde_json::json!({"ok": true}),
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
    let name = InputName::new(&path);
    // The report's own `file` and `file_hex` members come first, so the
    // counted prefix reaches past `file_hex` before the evidence is refused.
    #[derive(Serialize)]
    #[serde(untagged)]
    enum Out {
        Named(Named),
        Failure(FileFailure),
    }
    #[derive(Serialize)]
    struct Named {
        file: String,
        file_hex: Option<String>,
        evidence: Vec<u8>,
    }
    let named = |hex: Option<String>| Named {
        file: name.text.clone(),
        file_hex: hex,
        evidence: vec![1u8; 100_000],
    };
    let through_hex = format!(
        r#"{{"file":{},"file_hex":"{}""#,
        serde_json::to_string(&name.text).unwrap(),
        name.hex.as_deref().unwrap()
    )
    .len();
    let run = |cap: usize| {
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
            |_, _| Ok::<_, VerificationError>(()),
            |_, hex, ()| Out::Named(named(hex)),
            Out::Failure,
        )
        .unwrap()
        .0
    };
    // `used` is the counted prefix: with room for `file_hex` and a little
    // more it passes the `file_hex` member (the refusal is in the evidence).
    let json = run(through_hex + 10);
    let details = &json["results"][0]["error"]["details"];
    assert_eq!(details["resource"], "report_bytes");
    let (limit, used, requested) = (
        details["limit"].as_u64().unwrap(),
        details["used"].as_u64().unwrap(),
        details["requested"].as_u64().unwrap(),
    );
    assert!(used >= through_hex as u64, "{details}");
    assert!(used <= limit && used + requested > limit, "{details}");
    // A cap inside `file_hex` refuses there, with `used` short of it.
    let json = run(through_hex - 4);
    let details = &json["results"][0]["error"]["details"];
    assert!(details["used"].as_u64().unwrap() < through_hex as u64);
    // The refused chunk is `file_hex`'s own text; a result that stopped
    // carrying `file_hex` fails here, its refusal falling in the evidence,
    // one digit at a time.
    assert!(
        details["requested"].as_u64().unwrap() >= name.hex.as_ref().unwrap().len() as u64,
        "{details}"
    );
}

// Linux only: macOS refuses to create a file whose name is not UTF-8.
#[cfg(target_os = "linux")]
#[test]
fn a_failure_reserve_for_a_name_that_is_not_utf8_holds_its_file_hex() {
    use std::os::unix::ffi::OsStrExt;
    struct Scratch(PathBuf);
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let scratch =
        Scratch(std::env::temp_dir().join(format!("rssig-hex-failure-{}", std::process::id())));
    let _ = std::fs::remove_dir_all(&scratch.0);
    std::fs::create_dir_all(&scratch.0).unwrap();
    let path = scratch.0.join(std::ffi::OsStr::from_bytes(b"\xff\xff.bin"));
    // A filesystem that refuses such names (ZFS `utf8only`) cannot hold
    // this input: that is the setup's failure, not the CLI's.
    if let Err(error) = std::fs::write(&path, b"x") {
        assert_eq!(error.raw_os_error(), Some(libc::EILSEQ), "{error}");
        eprintln!("skipped: the temporary directory refuses names that are not UTF-8");
        return;
    }
    let name = InputName::new(&path);
    let reserve = FAILURE_REPORT_BYTES + name.failure_allowance(false);
    let failure_with = |hex: Option<String>, evidence: usize| {
        FileFailure::new(
            PathBuf::from(&name.text),
            VerificationError::new(ErrorCode::InvalidSignature, Stage::Cms, "bad")
                .detail("evidence", "x".repeat(evidence)),
        )
        .with_file_hex(hex)
    };
    let size = |failure: &FileFailure| serde_json::to_vec(failure).unwrap().len();
    let run = |evidence: usize| {
        let limits = super::super::limits::Limits {
            max_input_bytes: 4096,
            max_total_input_bytes: 4096,
            max_report_bytes: 1 << 20,
            max_total_report_bytes: 1 << 20,
        };
        execute::<(), _, _>(
            CommandName::Verify,
            vec![path.clone()],
            &limits,
            |_, _| Err(failure_with(None, evidence).error),
            |_, _, ()| serde_json::json!({}),
            |failure| serde_json::to_value(failure).unwrap(),
        )
        .unwrap()
        .0
    };
    // The largest evidence whose failure, `file_hex` included, fits.
    let fits = reserve - size(&failure_with(name.hex.clone(), 0));
    assert!(size(&failure_with(name.hex.clone(), fits)) == reserve);
    let json = run(fits);
    let result = &json["results"][0];
    assert_eq!(result["error"]["code"], "invalid_signature", "{result}");
    assert!(result["file_hex"].is_string(), "{result}");
    // One byte more passes the reserve only with `file_hex` counted: the
    // same failure without it still fits.
    assert!(size(&failure_with(None, fits + 1)) <= reserve);
    let json = run(fits + 1);
    let result = &json["results"][0];
    assert_eq!(
        result["error"]["code"], "resource_limit_exceeded",
        "{result}"
    );
    let details = &result["error"]["details"];
    assert_eq!(details["resource"], "failure_report_bytes");
    assert_eq!(details["limit"], reserve);
    assert_eq!(details["original_code"], "invalid_signature");
    assert!(result["file_hex"].is_string(), "{result}");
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
    // An error alone, and what a verification that rejected the file answers.
    for refuse in [Refused::Error, rejected] {
        let (json, code) = execute::<(), _, _>(
            CommandName::Verify,
            vec![path.clone(), path.clone()],
            &limits,
            |_, _| {
                Err(refuse(VerificationError::new(
                    ErrorCode::InvalidSignature,
                    Stage::Cms,
                    "bad",
                )))
            },
            |_, _, ()| Report::Unserializable,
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
            // The error that took the failure's place stands alone.
            for member in ANSWERED {
                assert!(result.get(member).is_none(), "{member}: {result}");
            }
        }
        // The root problem is the one the first result reports.
        assert_eq!(json["type"], results[0]["error"]["type"]);
    }
}

// Unix: a name that is not UTF-8 needs `OsStr::from_bytes`; the input is
// missing, so no file has to be created.
#[cfg(unix)]
#[test]
fn a_failure_report_that_does_not_serialize_keeps_file_hex() {
    use std::os::unix::ffi::OsStrExt;
    let limits = super::super::limits::Limits {
        max_input_bytes: 4096,
        max_total_input_bytes: 1 << 20,
        max_report_bytes: 1 << 20,
        max_total_report_bytes: 1 << 20,
    };
    let path = Path::new(std::ffi::OsStr::from_bytes(
        b"/nonexistent-rssig-dir/\xff-missing.exe",
    ))
    .to_path_buf();
    let (json, code) = execute::<(), _, VerificationError>(
        CommandName::Verify,
        vec![path],
        &limits,
        |_, _| Ok(()),
        |_, _, ()| Report::Unserializable,
        Report::RefusedFailure,
    )
    .unwrap();
    assert_eq!(code, 1);
    let result = &json["results"][0];
    assert_eq!(result["error"]["code"], "internal_error", "{result}");
    assert_eq!(result["error"]["details"]["original_code"], "read_failed");
    assert_eq!(
        result["file_hex"],
        "2f6e6f6e6578697374656e742d72737369672d6469722fff2d6d697373696e672e657865"
    );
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
    assert_eq!(error.details().get("io_kind"), Some(&Value::from("other")));
    assert!(
        !error.details().contains_key("os_error"),
        "{:?}",
        error.details()
    );
    let with = std::io::Error::from_raw_os_error(libc::ENOENT);
    let error = read_failure(&name, &with);
    assert_eq!(
        error.details().get("os_error"),
        Some(&Value::from(libc::ENOENT))
    );
}
