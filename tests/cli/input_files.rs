//! How the CLI reads its input files and writes its one document: names that
//! are not UTF-8, inputs that are not readable regular files, repeated and
//! mixed batches, and writers that fail (CLI candidate rules `input-names`,
//! `read-errors`, `exit-codes` and `output-stream`, docs/cli.md).
use rssig::cli;
use rssig_engine::domain::{CommandReport, FileResult, ParseFileResult};
use serde_json::Value;
use std::{
    ffi::OsString,
    io::{self, Write},
    path::{Path, PathBuf},
};

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}

fn verify_args(inputs: impl IntoIterator<Item = OsString>) -> Vec<OsString> {
    let mut args: Vec<OsString> = [
        "rssig",
        "verify",
        "--integrity-only",
        "--time",
        "1800000000",
    ]
    .into_iter()
    .map(OsString::from)
    .collect();
    args.extend(inputs);
    args
}

/// Run in-process with separate writers and require exactly one JSON
/// document on stdout, nothing on stderr, and a document the public domain
/// types read back.
fn run_json(args: Vec<OsString>) -> (u8, Value) {
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let code = cli::run_with_writers(args, &mut stdout, &mut stderr).unwrap();
    assert!(stderr.is_empty(), "{}", String::from_utf8_lossy(&stderr));
    assert!(stdout.ends_with(b"\n"));
    let json: Value = serde_json::from_slice(&stdout).expect("exactly one JSON document");
    if json["command"] == "parse" {
        serde_json::from_value::<CommandReport<ParseFileResult>>(json.clone()).unwrap();
    } else {
        serde_json::from_value::<CommandReport<FileResult>>(json.clone()).unwrap();
    }
    (code, json)
}

/// A name of `prefix`, the byte 0xFF (never valid UTF-8) and `suffix`, in
/// a directory of this test's own under the system temporary directory.
#[cfg(unix)]
fn non_utf8_path(directory: &Path, prefix: &str, suffix: &str) -> PathBuf {
    use std::os::unix::ffi::OsStrExt;
    let mut name = prefix.as_bytes().to_vec();
    name.push(0xff);
    name.extend_from_slice(suffix.as_bytes());
    let path = directory.join(std::ffi::OsStr::from_bytes(&name));
    assert!(path.to_str().is_none(), "the name must not be UTF-8");
    path
}

/// The lowercase hex of a path's bytes, as `file_hex` reports them.
#[cfg(unix)]
fn hex(path: &Path) -> String {
    use std::os::unix::ffi::OsStrExt;
    path.as_os_str()
        .as_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// A fresh directory for one test, removed when dropped.
struct Scratch(PathBuf);
impl Scratch {
    fn new(test: &str) -> Self {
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

// Unix only: a Unix path is any bytes, so a name that is not UTF-8 is built
// from `OsStr::from_bytes`. On Windows a path is UTF-16 and such a name is an
// unpaired surrogate; rssig supports macOS and Linux only (README), and no
// test builds one, so off Unix nothing exercises `file_hex`. The unit test
// `input_names_are_lossy_text_with_exact_hex` in `src/cli/batch/tests.rs`
// covers the naming itself, its non-UTF-8 half on Unix only.
#[cfg(unix)]
#[test]
fn a_missing_input_whose_name_is_not_utf8_is_one_read_failed_result() {
    let scratch = Scratch::new("missing-non-utf8");
    let path = non_utf8_path(&scratch.0, "missing-", ".exe");
    let lossy = path.to_string_lossy().into_owned();
    let (code, json) = run_json(verify_args([path.clone().into_os_string()]));
    assert_eq!(code, 1);
    let result = &json["results"][0];
    assert_eq!(result["ok"], false);
    assert_eq!(result["file"], lossy.as_str());
    assert!(lossy.contains('\u{fffd}'));
    assert_eq!(result["file_hex"], hex(&path));
    let error = &result["error"];
    assert_eq!(error["code"], "read_failed");
    assert_eq!(error["stage"], "input");
    assert_eq!(error["details"]["file"], lossy.as_str());
    assert_eq!(error["details"]["file_hex"], hex(&path));
    // Most filesystems report the missing file; APFS on macOS, and ZFS with
    // `utf8only`, refuse a name that is not UTF-8 before looking it up
    // (EILSEQ, `other`).
    let details = &error["details"];
    assert!(
        details["io_kind"] == "not_found"
            || (details["io_kind"] == "other" && details["os_error"] == libc::EILSEQ),
        "{details}"
    );
    assert_eq!(json["type"], error["type"]);
}

// Linux only: APFS and HFS+ on macOS refuse to create a file whose name is
// not UTF-8, so there such an input can only be missing (the test above).
#[cfg(target_os = "linux")]
#[test]
fn an_input_whose_name_is_not_utf8_is_verified_and_named_by_its_bytes() {
    let scratch = Scratch::new("present-non-utf8");
    let path = non_utf8_path(&scratch.0, "good-", ".exe");
    // A filesystem that refuses such names (ZFS `utf8only`) cannot hold
    // this input: that is the setup's failure, not the CLI's.
    if let Err(error) = std::fs::copy(fixture("good-pe64.exe"), &path) {
        assert_eq!(error.raw_os_error(), Some(libc::EILSEQ), "{error}");
        eprintln!("skipped: the temporary directory refuses names that are not UTF-8");
        return;
    }
    let (code, json) = run_json(verify_args([path.clone().into_os_string()]));
    assert_eq!(code, 0, "{json}");
    let result = &json["results"][0];
    assert_eq!(result["ok"], true);
    assert_eq!(result["file"], path.to_string_lossy().as_ref());
    assert_eq!(result["file_hex"], hex(&path));
    // `parse` names its inputs the same way.
    let args = vec![
        OsString::from("rssig"),
        "parse".into(),
        path.clone().into_os_string(),
    ];
    let (code, json) = run_json(args);
    assert_eq!(code, 0, "{json}");
    assert_eq!(json["results"][0]["file"], path.to_string_lossy().as_ref());
    assert_eq!(json["results"][0]["file_hex"], hex(&path));
}

#[test]
fn an_input_whose_name_is_utf8_carries_no_file_hex() {
    let missing = fixture("missing.exe");
    let (code, json) = run_json(verify_args([
        fixture("good-pe64.exe").into_os_string(),
        missing.clone().into_os_string(),
    ]));
    assert_eq!(code, 1);
    for result in json["results"].as_array().unwrap() {
        assert!(result.get("file_hex").is_none(), "{result}");
    }
    let details = &json["results"][1]["error"]["details"];
    assert_eq!(details["file"], missing.to_str().unwrap());
    assert!(details.get("file_hex").is_none(), "{details}");
    // The path is in `file` and `details.file`, never in `message`.
    let error = &json["results"][1]["error"];
    for member in ["message", "detail"] {
        let text = error[member].as_str().unwrap();
        assert!(text.starts_with("reading the input: "), "{text}");
        assert!(!text.contains("missing.exe"), "{text}");
    }
}

#[cfg(unix)]
#[test]
fn an_input_that_cannot_be_opened_for_lack_of_permission_is_read_failed() {
    use std::os::unix::fs::PermissionsExt;
    let scratch = Scratch::new("permission-denied");
    let path = scratch.0.join("locked.exe");
    std::fs::copy(fixture("good-pe64.exe"), &path).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000)).unwrap();
    // Root, or a process with CAP_DAC_OVERRIDE, opens it anyway: then this
    // checks nothing, and says so. CI's runners are not root.
    if std::fs::File::open(&path).is_ok() {
        eprintln!("skipped: this process reads a mode-000 file");
        return;
    }
    let (code, json) = run_json(verify_args([path.clone().into_os_string()]));
    assert_eq!(code, 1);
    let error = &json["results"][0]["error"];
    assert_eq!(error["code"], "read_failed");
    assert_eq!(error["details"]["io_kind"], "permission_denied");
    assert_eq!(error["details"]["os_error"], libc::EACCES);
}

#[cfg(unix)]
#[test]
fn inputs_that_are_not_readable_regular_files_are_read_failed_results() {
    // A directory and a device open but are not regular files
    // (`invalid_input`, no OS error, so `os_error` is left out, LIB-T022);
    // a path through a regular file fails to open (`not_a_directory`,
    // ENOTDIR). A case's `input`/`inputs` cannot name these: the schema's
    // `fixtureName` is a plain file name, as CLI-T003 found
    // (`specification_a_case_input_is_a_plain_fixture_file`); a bare command
    // argument can, unflagged (TEST-T040).
    let inputs = [
        (fixture(""), "invalid_input", None),
        (PathBuf::from("/dev/null"), "invalid_input", None),
        (
            fixture("good-pe64.exe").join("inner.exe"),
            "not_a_directory",
            Some(i64::from(libc::ENOTDIR)),
        ),
    ];
    for (path, io_kind, os_error) in inputs {
        let (code, json) = run_json(verify_args([path.clone().into_os_string()]));
        assert_eq!(code, 1, "{}", path.display());
        let error = &json["results"][0]["error"];
        assert_eq!(error["code"], "read_failed", "{}", path.display());
        assert_eq!(error["details"]["io_kind"], io_kind, "{}", path.display());
        // `as_i64` reads `null` and a missing member alike; ask which.
        assert_eq!(
            error["details"].get("os_error").map(|v| v.as_i64()),
            os_error.map(Some),
            "{}",
            path.display()
        );
    }
}

#[test]
fn a_repeated_input_is_read_and_reported_each_time_it_is_named() {
    let good = fixture("good-pe64.exe");
    let size = std::fs::metadata(&good).unwrap().len();
    let args = verify_args([good.clone().into_os_string(), good.clone().into_os_string()]);
    let (code, json) = run_json(args.clone());
    assert_eq!(code, 0);
    let results = json["results"].as_array().unwrap();
    assert_eq!(results.len(), 2);
    assert_eq!(results[0], results[1]);
    // Each naming is charged to the batch's input budget: room for one copy
    // only makes the second a host-limit failure.
    let mut limited = args;
    limited.splice(
        2..2,
        ["--max-total-input-bytes".into(), size.to_string().into()],
    );
    let (code, json) = run_json(limited);
    assert_eq!(code, 1);
    assert_eq!(json["results"][0]["ok"], true);
    let error = &json["results"][1]["error"];
    assert_eq!(error["code"], "resource_limit_exceeded");
    assert_eq!(error["details"]["resource"], "total_input_bytes");
}

#[cfg(unix)]
#[test]
fn a_mixed_batch_reports_every_input_once_in_argument_order() {
    let scratch = Scratch::new("mixed");
    let non_utf8 = non_utf8_path(&scratch.0, "missing-", ".exe");
    let inputs = [
        fixture("good-pe64.exe"),
        fixture("missing.exe"),
        fixture("bad-image-digest.exe"),
        fixture(""),
        non_utf8.clone(),
        fixture("good-pe64.exe"),
    ];
    let (code, json) = run_json(verify_args(
        inputs.iter().map(|p| p.clone().into_os_string()),
    ));
    assert_eq!(code, 1);
    let results = json["results"].as_array().unwrap();
    let codes: Vec<&Value> = results.iter().map(|r| &r["error"]["code"]).collect();
    assert_eq!(
        codes,
        [
            &Value::Null,
            &Value::from("read_failed"),
            &Value::from("image_digest_mismatch"),
            &Value::from("read_failed"),
            &Value::from("read_failed"),
            &Value::Null,
        ]
    );
    for (result, input) in results.iter().zip(&inputs) {
        assert_eq!(result["file"], input.to_string_lossy().as_ref());
    }
    assert_eq!(results[4]["file_hex"], hex(&non_utf8));
    // The first failed input supplies the root problem.
    assert_eq!(json["type"], results[1]["error"]["type"]);
    assert_eq!(json["detail"], results[1]["error"]["detail"]);
}

/// A writer that accepts `budget` bytes, then fails writing; and fails
/// every flush when `flush_fails`.
struct Failing {
    written: Vec<u8>,
    budget: usize,
    flush_fails: bool,
    flushed: bool,
}
impl Failing {
    fn new(budget: usize, flush_fails: bool) -> Self {
        Self {
            written: Vec::new(),
            budget,
            flush_fails,
            flushed: false,
        }
    }
}
impl Write for Failing {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let room = self.budget - self.written.len();
        if room == 0 {
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "write failed"));
        }
        let n = bytes.len().min(room);
        self.written.extend_from_slice(&bytes[..n]);
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        if self.flush_fails {
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "flush failed"));
        }
        self.flushed = true;
        Ok(())
    }
}

#[test]
fn the_document_is_flushed_and_a_flush_failure_is_returned() {
    let args = || verify_args([fixture("unsigned.exe").into_os_string()]);
    // A writer that works: the whole document, then a flush.
    let mut stdout = Failing::new(usize::MAX, false);
    let mut stderr = Vec::new();
    assert_eq!(
        cli::run_with_writers(args(), &mut stdout, &mut stderr).unwrap(),
        1
    );
    assert!(stdout.flushed);
    serde_json::from_slice::<Value>(&stdout.written).expect("one JSON document");
    // Every byte written but the flush failing is an error, not success.
    let mut stdout = Failing::new(usize::MAX, true);
    let error = cli::run_with_writers(args(), &mut stdout, &mut stderr).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
    assert_eq!(error.to_string(), "flush failed");
    serde_json::from_slice::<Value>(&stdout.written).expect("one JSON document");
    assert!(stderr.is_empty());
    // Plain-text output is flushed too, on its own stream.
    let mut stdout = Vec::new();
    let mut stderr = Failing::new(usize::MAX, true);
    let error = cli::run_with_writers(["rssig", "verify"], &mut stdout, &mut stderr).unwrap_err();
    assert_eq!(error.to_string(), "flush failed");
    assert!(stdout.is_empty());
    assert!(
        String::from_utf8(stderr.written)
            .unwrap()
            .starts_with("error:")
    );
    let mut output = Failing::new(usize::MAX, true);
    assert!(cli::run(["rssig", "--version"], &mut output).is_err());
}

#[test]
fn a_writer_that_fails_part_way_returns_its_error_without_panicking() {
    // Fail at every point of the document: the first byte, the middle, the
    // trailing newline.
    let args = || verify_args([fixture("unsigned.exe").into_os_string()]);
    let mut full = Vec::new();
    cli::run(args(), &mut full).unwrap();
    for budget in [0, 1, full.len() / 2, full.len() - 1] {
        let mut stdout = Failing::new(budget, false);
        let mut stderr = Vec::new();
        let error = cli::run_with_writers(args(), &mut stdout, &mut stderr).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::BrokenPipe, "{budget}");
        assert_eq!(stdout.written, full[..budget], "{budget}");
        assert!(!stdout.flushed, "{budget}");
        assert!(stderr.is_empty());
    }
    // A failing stderr fails an argument error the same way, exit 2 never
    // reaching the caller as success.
    let mut stdout = Vec::new();
    let mut stderr = Failing::new(3, false);
    let error = cli::run_with_writers(["rssig", "verify"], &mut stdout, &mut stderr).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
    assert!(stdout.is_empty());
}

#[test]
fn argument_errors_about_inputs_stay_plain_text_with_exit_2() {
    // More inputs than the host allows, and a path over 4096 bytes: no
    // input is read and no JSON is written.
    let many = verify_args((0..129).map(|_| fixture("good-pe64.exe").into_os_string()));
    let long = verify_args([OsString::from("a".repeat(4097))]);
    for (args, message) in [
        (many, "at most 128 file paths"),
        (long, "must not exceed 4096 bytes"),
    ] {
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        assert_eq!(
            cli::run_with_writers(args, &mut stdout, &mut stderr).unwrap(),
            2
        );
        assert!(stdout.is_empty());
        let text = String::from_utf8(stderr).unwrap();
        assert!(
            text.starts_with("error:") && text.contains(message),
            "{text}"
        );
        assert!(serde_json::from_str::<Value>(&text).is_err());
    }
}

/// Reading a failure report back through the domain types keeps `file_hex`
/// (LIB-T024), for `verify` and `parse`; the successes are in
/// `reading_a_success_back_keeps_file_hex`, and a UTF-8 name leaves it out
/// rather than writing `null`.
#[cfg(unix)]
#[test]
fn reading_a_report_back_keeps_file_hex() {
    let scratch = Scratch::new("read-back-non-utf8");
    let path = non_utf8_path(&scratch.0, "missing-", ".exe");
    let (_, json) = run_json(verify_args([path.clone().into_os_string()]));
    let report: CommandReport<FileResult> = serde_json::from_value(json.clone()).unwrap();
    let FileResult::Failure(failure) = &report.results[0] else {
        panic!("{json}");
    };
    assert_eq!(failure.file_hex.as_deref(), Some(hex(&path).as_str()));
    // Writing it again reproduces the document.
    assert_eq!(serde_json::to_value(&report).unwrap(), json);

    let args = vec![
        OsString::from("rssig"),
        "parse".into(),
        path.clone().into_os_string(),
    ];
    let (_, json) = run_json(args);
    let report: CommandReport<ParseFileResult> = serde_json::from_value(json.clone()).unwrap();
    let ParseFileResult::Failure(failure) = &report.results[0] else {
        panic!("{json}");
    };
    assert_eq!(failure.file_hex.as_deref(), Some(hex(&path).as_str()));
    assert_eq!(serde_json::to_value(&report).unwrap(), json);
}

#[cfg(target_os = "linux")]
#[test]
fn reading_a_success_back_keeps_file_hex() {
    let scratch = Scratch::new("read-back-success");
    let path = non_utf8_path(&scratch.0, "good-", ".exe");
    if let Err(error) = std::fs::copy(fixture("good-pe64.exe"), &path) {
        assert_eq!(error.raw_os_error(), Some(libc::EILSEQ), "{error}");
        eprintln!("skipped: the temporary directory refuses names that are not UTF-8");
        return;
    }
    let (_, json) = run_json(verify_args([path.clone().into_os_string()]));
    let report: CommandReport<FileResult> = serde_json::from_value(json.clone()).unwrap();
    let FileResult::Success(success) = &report.results[0] else {
        panic!("{json}");
    };
    assert_eq!(success.file_hex.as_deref(), Some(hex(&path).as_str()));
    assert_eq!(serde_json::to_value(&report).unwrap(), json);
    let args = vec![
        OsString::from("rssig"),
        "parse".into(),
        path.clone().into_os_string(),
    ];
    let (_, json) = run_json(args);
    let report: CommandReport<ParseFileResult> = serde_json::from_value(json.clone()).unwrap();
    let ParseFileResult::Success(success) = &report.results[0] else {
        panic!("{json}");
    };
    assert_eq!(success.file_hex.as_deref(), Some(hex(&path).as_str()));
    assert_eq!(serde_json::to_value(&report).unwrap(), json);
}

#[test]
fn a_utf8_name_reads_back_without_file_hex() {
    let (_, json) = run_json(verify_args([fixture("good-pe64.exe").into_os_string()]));
    let report: CommandReport<FileResult> = serde_json::from_value(json.clone()).unwrap();
    let FileResult::Success(success) = &report.results[0] else {
        panic!("{json}");
    };
    assert_eq!(success.file_hex, None);
    let written = serde_json::to_value(&report).unwrap();
    assert!(written["results"][0].get("file_hex").is_none());
    assert_eq!(written, json);
}
