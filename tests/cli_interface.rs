#[path = "common/crosscheck.rs"]
mod crosscheck;
use rssig::cli;
use serde_json::Value;

#[cfg(not(feature = "system-roots"))]
#[test]
fn unavailable_system_roots_require_explicit_policy_instead_of_downgrading_trust() {
    let input = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/good-pe64.exe");
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let exit = cli::run_with_writers(
        [
            "rssig",
            "verify",
            "--no-revocation",
            "--time",
            "1800000000",
            input,
        ],
        &mut stdout,
        &mut stderr,
    )
    .unwrap();
    assert_eq!(exit, 2);
    assert!(stdout.is_empty());
    let stderr = String::from_utf8(stderr).unwrap();
    assert!(stderr.contains("system roots are unavailable in this build"));
    assert!(stderr.contains("--no-system-roots"));
}

#[test]
fn missing_files_are_plain_usage_errors() {
    let case: Value =
        serde_json::from_str(include_str!("fixtures/cli-missing-files.json")).unwrap();
    let argv: Vec<_> = case["argv"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let exit = cli::run_with_writers(argv, &mut stdout, &mut stderr).unwrap();
    assert_eq!(exit, case["exit_code"].as_u64().unwrap() as u8);
    assert_eq!(
        String::from_utf8(stdout).unwrap(),
        case["stdout"].as_str().unwrap()
    );
    assert!(serde_json::from_slice::<Value>(&stderr).is_err());
    let text = String::from_utf8(stderr).unwrap();
    for fragment in case["stderr_contains"].as_array().unwrap() {
        assert!(text.contains(fragment.as_str().unwrap()));
    }
}

#[test]
fn invalid_arguments_are_captured_without_exiting_the_test_process() {
    let (exit, stdout, stderr) = invoke_raw(&["rssig".into(), "verify".into()]);
    assert_eq!(exit, 2);
    assert!(stdout.is_empty());
    assert!(stderr.starts_with("error:"));
    assert!(stderr.contains("<FILES>..."));
}

#[test]
fn help_is_plain_text_on_stdout() {
    let (exit, stdout, stderr) = invoke_raw(&["rssig".into(), "--help".into()]);
    assert_eq!(exit, 0);
    assert!(stderr.is_empty());
    assert!(stdout.contains("Usage:"));
    assert!(stdout.contains("verify"));
    assert!(serde_json::from_str::<Value>(&stdout).is_err());
}

fn fixture(name: &str) -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}

fn invoke(arguments: &[std::ffi::OsString]) -> (u8, Value) {
    let (code, stdout, stderr) = invoke_raw(arguments);
    assert!(stderr.is_empty());
    (code, serde_json::from_str(&stdout).unwrap())
}

fn invoke_raw(arguments: &[std::ffi::OsString]) -> (u8, String, String) {
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let code = cli::run_with_writers(arguments, &mut stdout, &mut stderr).unwrap();
    (
        code,
        String::from_utf8(stdout).unwrap(),
        String::from_utf8(stderr).unwrap(),
    )
}

#[test]
fn multiple_inputs_preserve_successes_and_each_problem_in_input_order() {
    let args = vec![
        "rssig".into(),
        "verify".into(),
        "--integrity-only".into(),
        "--time".into(),
        "1800000000".into(),
        fixture("good-pe64.exe").into_os_string(),
        fixture("bad-image-digest.exe").into_os_string(),
        fixture("not-pe.bin").into_os_string(),
    ];
    let (code, json) = invoke(&args);
    assert_eq!(code, 1);
    assert_eq!(json["results"].as_array().unwrap().len(), 3);
    assert_eq!(json["results"][0]["ok"], true);
    assert_eq!(json["results"][1]["error"]["code"], "image_digest_mismatch");
    assert_eq!(json["results"][2]["error"]["code"], "unsupported_format");
    assert_eq!(json["results"][2]["error"]["stage"], "input");
    assert_eq!(json["type"], json["results"][1]["error"]["type"]);
}

#[test]
fn version_is_plain_text_on_stdout() {
    let (code, stdout, stderr) = invoke_raw(&["rssig".into(), "--version".into()]);
    assert_eq!(code, 0);
    assert!(stderr.is_empty());
    assert_eq!(stdout, format!("rssig {}\n", env!("CARGO_PKG_VERSION")));
}

#[test]
fn unknown_subcommands_are_argument_problems() {
    let (code, stdout, stderr) = invoke_raw(&["rssig".into(), "does-not-exist".into()]);
    assert_eq!(code, 2);
    assert!(stdout.is_empty());
    assert!(stderr.contains("unrecognized subcommand"));
    assert!(stderr.contains("'does-not-exist'"));
}

#[test]
fn old_test_runner_is_no_longer_a_product_command() {
    let (code, stdout, stderr) = invoke_raw(&["rssig".into(), "test".into()]);
    assert_eq!(code, 2);
    assert!(stdout.is_empty());
    assert!(stderr.contains("unrecognized subcommand"));
    assert!(stderr.contains("'test'"));
}

#[test]
fn integrity_only_conflicts_with_trust_policy_flags() {
    let (code, stdout, stderr) = invoke_raw(&[
        "rssig".into(),
        "verify".into(),
        "--integrity-only".into(),
        "--no-system-roots".into(),
        fixture("good-pe64.exe").into_os_string(),
    ]);
    assert_eq!(code, 2);
    assert!(stdout.is_empty());
    assert!(stderr.contains("cannot be used with"));
}

/// TSA-003's critical-TSA-EKU policy judges a TSA certificate, which integrity-only
/// verification never does: asking for both is an argument error, not a
/// flag silently ignored.
#[test]
fn integrity_only_conflicts_with_the_critical_tsa_eku_requirement() {
    let (code, stdout, stderr) = invoke_raw(&[
        "rssig".into(),
        "verify".into(),
        "--integrity-only".into(),
        "--require-critical-tsa-eku".into(),
        fixture("good-pe64.exe").into_os_string(),
    ]);
    assert_eq!(code, 2);
    assert!(stdout.is_empty());
    assert!(stderr.contains("cannot be used with"), "{stderr}");
    assert!(stderr.contains("--require-critical-tsa-eku"), "{stderr}");
}

fn configuration_problem(flag: &str, file: &str) {
    let mut args: Vec<std::ffi::OsString> = [
        "rssig",
        "verify",
        "--no-system-roots",
        "--no-revocation",
        "--time",
        "1800000000",
    ]
    .into_iter()
    .map(Into::into)
    .collect();
    args.extend([
        flag.into(),
        fixture(file).into_os_string(),
        fixture("good-pe64.exe").into_os_string(),
    ]);
    let (code, stdout, stderr) = invoke_raw(&args);
    assert_eq!(code, 2);
    assert!(stdout.is_empty());
    assert!(stderr.starts_with("error:"));
    assert!(stderr.contains(file));
    assert!(serde_json::from_str::<Value>(&stderr).is_err());
}

#[test]
fn missing_roots_are_configuration_problems() {
    configuration_problem("--roots", "missing-root.der");
}
#[test]
fn malformed_roots_are_configuration_problems() {
    configuration_problem("--roots", "not-pe.bin");
}
#[test]
fn missing_crls_are_configuration_problems() {
    configuration_problem("--crl", "missing.crl");
}
#[test]
fn malformed_crls_are_configuration_problems() {
    configuration_problem("--crl", "not-pe.bin");
}

#[test]
fn verification_without_time_uses_the_clock_without_affecting_unsigned_errors() {
    // Unsigned input makes this assertion independent of the wall clock.
    let (code, json) = invoke(&[
        "rssig".into(),
        "verify".into(),
        "--integrity-only".into(),
        fixture("unsigned.exe").into_os_string(),
    ]);
    assert_eq!(code, 1);
    assert_eq!(json["results"][0]["error"]["code"], "unsigned");
}

#[test]
fn writer_failures_are_returned_without_panicking() {
    struct Closed;
    impl std::io::Write for Closed {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "sink closed",
            ))
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let error = cli::run(["rssig", "--help"], Closed).unwrap_err();
    assert!(error.to_string().contains("sink closed"));
    let mut stdout = Vec::new();
    let error = cli::run_with_writers(["rssig", "verify"], &mut stdout, Closed).unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::BrokenPipe);
    assert!(stdout.is_empty());
    let mut stderr = Vec::new();
    let args = [
        "rssig".into(),
        "verify".into(),
        "--integrity-only".into(),
        "--time".into(),
        "1800000000".into(),
        fixture("unsigned.exe").into_os_string(),
    ];
    let error = cli::run_with_writers(args, Closed, &mut stderr).unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::BrokenPipe);
    assert!(stderr.is_empty());
}

#[test]
fn single_writer_entry_point_captures_plain_command_diagnostics() {
    let mut output = Vec::new();
    assert_eq!(cli::run(["rssig", "verify"], &mut output).unwrap(), 2);
    assert!(String::from_utf8(output).unwrap().starts_with("error:"));
}

/// A writer whose every write fails with a fixed kind and text, like `> /dev/full`.
struct Failing(std::io::ErrorKind, &'static str);
impl std::io::Write for Failing {
    fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
        Err(std::io::Error::new(self.0, self.1))
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn unsigned_arguments() -> [std::ffi::OsString; 6] {
    [
        "rssig".into(),
        "verify".into(),
        "--integrity-only".into(),
        "--time".into(),
        "1800000000".into(),
        fixture("unsigned.exe").into_os_string(),
    ]
}

#[test]
fn the_process_entry_says_on_stderr_why_it_exits_2_after_a_stdout_write_failure() {
    let mut stderr = Vec::new();
    let failing = Failing(std::io::ErrorKind::StorageFull, "No space left on device");
    let exit = cli::run_process(unsigned_arguments(), Ok(failing), &mut stderr);
    assert_eq!(exit, 2);
    assert_eq!(
        String::from_utf8(stderr).unwrap(),
        "error: cannot write stdout: No space left on device\n"
    );
}

#[test]
fn the_process_entry_exits_2_without_panicking_when_stderr_keeps_failing() {
    // The usage error goes to stderr, which fails; the line about that
    // failure goes to the same writer and fails too, and is dropped. Two
    // attempts, and exit 2 whatever the writer does.
    struct Counting(usize);
    impl std::io::Write for Counting {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            self.0 += 1;
            Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "stderr closed",
            ))
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut stderr = Counting(0);
    assert_eq!(
        cli::run_process(["rssig", "verify"], Ok(Vec::new()), &mut stderr),
        2
    );
    assert_eq!(stderr.0, 2);
}

#[test]
fn the_process_entry_reports_a_stdout_failure_of_help_and_version() {
    for arguments in [vec!["rssig", "--help"], vec!["rssig", "--version"]] {
        let mut stderr = Vec::new();
        let failing = Failing(std::io::ErrorKind::BrokenPipe, "sink closed");
        assert_eq!(cli::run_process(arguments, Ok(failing), &mut stderr), 2);
        assert_eq!(
            String::from_utf8(stderr).unwrap(),
            "error: cannot write stdout: sink closed\n"
        );
    }
}

#[test]
fn the_process_entry_adds_nothing_when_the_output_is_written() {
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    assert_eq!(
        cli::run_process(unsigned_arguments(), Ok(&mut stdout), &mut stderr),
        1
    );
    assert!(stderr.is_empty());
    let json: Value = serde_json::from_slice(&stdout).unwrap();
    assert_eq!(json["results"][0]["error"]["code"], "unsigned");
    let mut stdout = Vec::new();
    assert_eq!(
        cli::run_process(["rssig", "--help"], Ok(&mut stdout), &mut stderr),
        0
    );
    assert!(stderr.is_empty());
    assert!(String::from_utf8(stdout).unwrap().contains("Usage:"));
    assert_eq!(
        cli::run_process(["rssig", "verify"], Ok(Vec::new()), &mut stderr),
        2
    );
    assert!(String::from_utf8(stderr).unwrap().starts_with("error:"));
}

#[test]
fn the_binary_calls_nothing_but_the_process_entry() {
    // `main` is not called by tests, so this guard keeps it one call to
    // `run_process` and no decision of its own: another entry point or a
    // second path from an `io::Error` to an exit code would be untested.
    let main = package_file("src/main.rs");
    assert_eq!(main.matches("cli::").count(), 1, "{main}");
    assert!(main.contains("rssig::cli::run_process("), "{main}");
    for decision in [
        "Err", "unwrap", "map_err", "is_err", "match ", "if ", "exit(",
    ] {
        assert!(!main.contains(decision), "`{decision}` in main:\n{main}");
    }
    // The stdout it passes is the startup probe's (CLI-T019), which only
    // says whether stdout could take a byte: it names no `cli` item but the
    // reason, writes nothing and decides no exit code; `run_process` does.
    assert!(main.contains("startup::stdout(),"), "{main}");
    let startup = package_file("src/startup.rs");
    assert_eq!(startup.matches("cli::").count(), 1, "{startup}");
    assert!(startup.contains("use rssig::cli::UnwritableStdout;"));
    for decision in [
        "exit",
        "ExitCode",
        "run_process(",
        "write!",
        "writeln!",
        "print",
        "Write",
    ] {
        assert!(
            !startup.contains(decision),
            "`{decision}` in src/startup.rs:\n{startup}"
        );
    }
}

fn package_file(path: &str) -> String {
    std::fs::read_to_string(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(path)).unwrap()
}

#[test]
fn the_process_entry_names_stdout_when_only_its_flush_fails() {
    // A buffered stdout loses its data at the flush, which is why the CLI
    // flushes (CLI-T003); that failure is named like a failed write.
    struct FlushFails(Vec<u8>);
    impl std::io::Write for FlushFails {
        fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
            self.0.write(buffer)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Err(std::io::Error::other("flush refused"))
        }
    }
    let mut stderr = Vec::new();
    assert_eq!(
        cli::run_process(
            ["rssig", "--version"],
            Ok(FlushFails(Vec::new())),
            &mut stderr
        ),
        2
    );
    assert_eq!(
        String::from_utf8(stderr).unwrap(),
        "error: cannot write stdout: flush refused\n"
    );
}

#[test]
fn the_process_entry_names_stderr_when_its_first_write_fails_and_the_line_still_gets_through() {
    // A usage error is written to stderr; the first write fails and the next
    // succeeds, so the line about the failure is the whole of what stderr holds.
    struct FailsOnce(Vec<u8>, bool);
    impl std::io::Write for FailsOnce {
        fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
            if !std::mem::replace(&mut self.1, true) {
                return Err(std::io::Error::other("first write refused"));
            }
            self.0.write(buffer)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut stderr = FailsOnce(Vec::new(), false);
    assert_eq!(
        cli::run_process(["rssig", "verify"], Ok(Vec::new()), &mut stderr),
        2
    );
    assert_eq!(
        String::from_utf8(stderr.0).unwrap(),
        "error: cannot write stderr: first write refused\n"
    );
}

#[test]
fn the_process_entry_names_the_stream_for_a_zero_length_write() {
    // `write_all` turns `Ok(0)` into `WriteZero` outside the wrapper.
    struct Zero;
    impl std::io::Write for Zero {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Ok(0)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut stderr = Vec::new();
    assert_eq!(
        cli::run_process(["rssig", "--version"], Ok(Zero), &mut stderr),
        2
    );
    assert_eq!(
        String::from_utf8(stderr).unwrap(),
        "error: cannot write stdout: failed to write whole buffer\n"
    );
}

#[test]
fn the_process_entry_exits_2_and_runs_nothing_when_stdout_could_not_be_written_at_start() {
    // CLI-T019: the binary finds a closed stdout, or one not open for
    // writing, before Rust's runtime hides it, and hands the reason over in
    // place of the writer. Nothing is run: not the verification, whose
    // verdict would read as written, nor an argument error, nor help. The
    // arguments are never iterated; a run that goes ahead always iterates
    // them (checked below).
    for (reason, text) in [
        (
            cli::UnwritableStdout::Closed,
            "it was closed when the process started",
        ),
        (
            cli::UnwritableStdout::NotOpenForWriting,
            "it was not open for writing when the process started",
        ),
    ] {
        let mut arguments = unsigned_arguments().to_vec();
        arguments.push("does-not-exist.exe".into());
        for arguments in [
            unsigned_arguments().to_vec(),
            arguments,
            vec!["rssig".into(), "--help".into()],
            vec!["rssig".into(), "verify".into()],
        ] {
            let read = std::cell::Cell::new(false);
            let arguments = arguments.into_iter().inspect(|_| read.set(true));
            let mut stderr = Vec::new();
            let exit = cli::run_process(arguments, Err::<Vec<u8>, _>(reason), &mut stderr);
            assert_eq!(exit, 2, "{reason:?}");
            assert!(!read.get(), "{reason:?}: the arguments were read");
            assert_eq!(
                String::from_utf8(stderr).unwrap(),
                format!("error: cannot write stdout: {text}\n")
            );
        }
    }
    // The same probe of a run that does go ahead reads them.
    let read = std::cell::Cell::new(false);
    let arguments = ["rssig", "--version"]
        .into_iter()
        .inspect(|_| read.set(true));
    assert_eq!(cli::run_process(arguments, Ok(Vec::new()), Vec::new()), 0);
    assert!(read.get());
}

#[test]
fn the_process_entry_flushes_the_line_it_writes_to_stderr() {
    // An embedder's buffered stderr that does not flush on drop still gets
    // the line, after either kind of failure.
    struct Buffered {
        pending: Vec<u8>,
        flushed: Vec<u8>,
    }
    impl std::io::Write for Buffered {
        fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
            self.pending.write(buffer)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            self.flushed.append(&mut self.pending);
            Ok(())
        }
    }
    let unwritable = Err::<Vec<u8>, _>(cli::UnwritableStdout::Closed);
    let failing = Ok(Failing(std::io::ErrorKind::StorageFull, "disk full"));
    for (exit, expected) in [
        {
            let mut stderr = Buffered {
                pending: Vec::new(),
                flushed: Vec::new(),
            };
            let exit = cli::run_process(["rssig", "--version"], unwritable, &mut stderr);
            assert!(stderr.pending.is_empty());
            (
                exit,
                (stderr.flushed, "it was closed when the process started"),
            )
        },
        {
            let mut stderr = Buffered {
                pending: Vec::new(),
                flushed: Vec::new(),
            };
            let exit = cli::run_process(["rssig", "--version"], failing, &mut stderr);
            assert!(stderr.pending.is_empty());
            (exit, (stderr.flushed, "disk full"))
        },
    ] {
        assert_eq!(exit, 2);
        assert_eq!(
            String::from_utf8(expected.0).unwrap(),
            format!("error: cannot write stdout: {}\n", expected.1)
        );
    }
}

#[test]
fn the_process_entry_exits_2_when_stdout_was_unwritable_and_stderr_fails_too() {
    let failing = Failing(std::io::ErrorKind::BrokenPipe, "stderr closed");
    assert_eq!(
        cli::run_process(
            ["rssig", "--version"],
            Err::<Vec<u8>, _>(cli::UnwritableStdout::Closed),
            failing
        ),
        2
    );
}
