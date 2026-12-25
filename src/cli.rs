//! Clap-based, in-process CLI entry point and stream/exit-code contract.
// No `unwrap`, `expect`, `panic!`, `unreachable!` or indexing in the CLI's
// own code (CLI candidate rule `output-stream`, docs/cli.md): clippy rejects
// them in every build but tests', so a new one is a lint error, or an
// `allow` that says why it cannot panic. The lints are module-local: they do
// not cover arithmetic, nor code the CLI calls (`src/crl.rs` and the
// engine; the engine's `domain.rs`, `report.rs` and `trust/error.rs` deny
// `unwrap_used`, `expect_used`, `panic` and `unreachable`, LIB-T023).
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::unreachable,
        clippy::indexing_slicing
    )
)]
mod batch;
mod limits;
mod parse;
mod verify;

use anyhow::Result;
use clap::{Parser, Subcommand};
use serde_json::Value;
use std::{
    ffi::OsString,
    io::{self, Write},
};

#[derive(Parser)]
#[command(
    version,
    about = "Parse PE/CAB/NAVX/CMS metadata or verify embedded Windows PE/MSI/MSP/CAB/NAVX/PowerShell/WSH/MSIX/AppX Authenticode and RDP signatures in pure Rust; results are JSON"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Authenticate embedded signatures with explicit trust and revocation policy.
    Verify(verify::Args),
    /// Inspect untrusted signed PE/CAB/NAVX or standalone DER CMS metadata without verification.
    Parse(parse::Args),
}

/// A system-root listing for [`Host::system_roots`]: the roots found, as DER,
/// and the errors met, each as its `Display`.
pub type SystemRootListing<'a> = dyn Fn() -> (Vec<Vec<u8>>, Vec<String>) + 'a;

/// Collaborators an embedding application injects into the in-process CLI.
/// Everything is optional; [`Host::new`] reproduces [`run_with_writers`].
#[derive(Default)]
#[non_exhaustive]
pub struct Host<'a> {
    /// Replaces the built-in HTTP CRL source. Called only with `--fetch-crls`.
    pub crl_source: Option<&'a mut dyn rssig_engine::retrieval::CrlSource>,
    /// Receives verification diagnostics. Nothing is logged without one, and
    /// records never reach stdout or stderr. `parse` does not log.
    pub logger: Option<&'a dyn rssig_engine::log::Logger>,
    /// Replaces the operating system's root listing (the enumeration behind
    /// `rssig::roots::system_roots`, feature `system-roots`), in a build
    /// with or without that feature: it returns the roots found, as DER, and
    /// the errors met, each as its `Display`. Called only when `verify` uses
    /// system roots: neither `--no-system-roots` nor `--integrity-only`. The
    /// CLI hands both to `TrustStore::from_system_roots`, as it does the
    /// built-in listing, so an error, an empty listing or a root that does
    /// not load stops the command with exit 2 before any file is verified
    /// (TRUST-005). Its failure reads as the built-in listing's does
    /// ("system root enumeration failed", "empty system root store").
    pub system_roots: Option<&'a SystemRootListing<'a>>,
}

impl<'a> Host<'a> {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn with_crl_source(
        mut self,
        source: &'a mut dyn rssig_engine::retrieval::CrlSource,
    ) -> Self {
        self.crl_source = Some(source);
        self
    }
    pub fn with_logger(mut self, logger: &'a dyn rssig_engine::log::Logger) -> Self {
        self.logger = Some(logger);
        self
    }
    pub fn with_system_roots(mut self, roots: &'a SystemRootListing<'a>) -> Self {
        self.system_roots = Some(roots);
        self
    }
}

fn execute(command: Command, host: Host<'_>) -> Result<(Value, u8)> {
    match command {
        Command::Verify(args) => verify::execute(args, host),
        Command::Parse(args) => parse::execute(args),
    }
}

/// Parse argv (including the program name) and capture all CLI output in one sink.
///
/// Parse and verification results are JSON; usage/configuration errors, help, and version
/// are plain text. This convenience API combines stdout and stderr for embedders.
/// Use [`run_with_writers`] to preserve the process stream separation.
/// Neither entry point exits the process or changes the working directory.
///
/// ```
/// let mut output = Vec::new();
/// let code = rssig::cli::run(["rssig", "--version"], &mut output)?;
/// assert_eq!(code, 0);
/// assert!(String::from_utf8(output)?.starts_with("rssig "));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn run<I, T, W>(arguments: I, output: W) -> io::Result<u8>
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
    W: Write,
{
    dispatch(arguments, Host::new()).write(output)
}

/// Execute with separate output sinks, without exiting the calling process.
///
/// Parsing and verification emit one JSON document to stdout (exit 0 or 1). Argument and
/// configuration errors emit plain text to stderr (exit 2). Help/version emit
/// plain text to stdout (exit 0). Writer failures are returned to the caller.
pub fn run_with_writers<I, T, O, E>(arguments: I, stdout: O, stderr: E) -> io::Result<u8>
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
    O: Write,
    E: Write,
{
    run_with_host(arguments, stdout, stderr, Host::new())
}

/// The process entry point, which the binary calls with the process streams:
/// [`run_with_writers`], with a writer failure turned into exit code 2 and
/// one line on `stderr` that says which stream failed and why, such as
/// `error: cannot write stdout: No space left on device (os error 28)`.
///
/// `stdout` is the writer, or why the process's standard output could not
/// take a byte when it started ([`UnwritableStdout`]). Then nothing is run,
/// not even `--help`: the result is exit code 2 and the line
/// `error: cannot write stdout: <reason>`, where the run's output would
/// otherwise be dropped with an exit code that reads as written (CLI-T019).
///
/// Every other result is [`run_with_writers`]'s, unchanged. The line is
/// best effort, written and then flushed: when `stderr` is the writer that
/// failed and fails again, it is dropped and the exit code stays 2. It adds no panic of its own and never exits the process.
///
/// ```
/// use rssig::cli::{run_process, UnwritableStdout};
/// let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
/// assert_eq!(run_process(["rssig", "--version"], Ok(&mut stdout), &mut stderr), 0);
/// assert!(stderr.is_empty());
/// let closed = Err::<Vec<u8>, _>(UnwritableStdout::Closed);
/// assert_eq!(run_process(["rssig", "--version"], closed, &mut stderr), 2);
/// assert_eq!(
///     String::from_utf8(stderr)?,
///     "error: cannot write stdout: it was closed when the process started\n"
/// );
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn run_process<I, T, O, E>(
    arguments: I,
    stdout: Result<O, UnwritableStdout>,
    mut stderr: E,
) -> u8
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
    O: Write,
    E: Write,
{
    let stdout = match stdout {
        Ok(stdout) => stdout,
        Err(reason) => {
            // Nothing is read or verified, not even the arguments, since no
            // verdict could be reported.
            return explain(stderr, "stdout", &reason);
        }
    };
    let failed = std::cell::Cell::new(None);
    let outcome = run_with_writers(
        arguments,
        Watched {
            inner: stdout,
            name: "stdout",
            failed: &failed,
        },
        Watched {
            inner: &mut stderr,
            name: "stderr",
            failed: &failed,
        },
    );
    match outcome {
        Ok(code) => code,
        Err(error) => {
            // Best effort: with the failed writer being stderr itself, or
            // stderr closed, the explanation has nowhere to go. The error
            // comes from a write or flush (the one other source, a
            // serialization error, cannot come from a `Value`), so a stream
            // is named; "output" only keeps the line well formed.
            explain(stderr, failed.get().unwrap_or("output"), &error)
        }
    }
}

/// Exit code 2, with the line `error: cannot write <stream>: <cause>` on
/// `stderr`, written and flushed best effort: a buffered `stderr` an
/// embedder passes gets the line even if dropping it would not flush.
fn explain(mut stderr: impl Write, stream: &str, cause: &dyn std::fmt::Display) -> u8 {
    let _ = writeln!(stderr, "error: cannot write {stream}: {cause}");
    let _ = stderr.flush();
    2
}

/// Why the process's standard output cannot take a byte, as the binary finds
/// it before Rust's runtime starts; [`run_process`] takes it in place of a
/// writer and exits 2 (CLI-T019).
///
/// Neither case reaches a writer as an error: Rust's runtime opens
/// `/dev/null` in place of a closed standard descriptor before `main`, and
/// its `Stdout` counts a write that fails with `EBADF` (a descriptor not
/// open for writing) as written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum UnwritableStdout {
    /// The descriptor was closed when the process started (`rssig ... >&-`).
    Closed,
    /// The descriptor was open, but not for writing: for reading only
    /// (`rssig ... 1</dev/null`), or, on Linux, as an `O_PATH` descriptor or
    /// in access mode 3.
    NotOpenForWriting,
}

impl std::fmt::Display for UnwritableStdout {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Closed => "it was closed when the process started",
            Self::NotOpenForWriting => "it was not open for writing when the process started",
        })
    }
}

impl std::error::Error for UnwritableStdout {}

/// A writer that records its name in `failed` when a write or flush fails, so
/// [`run_process`] can say which stream the returned `io::Error` came from.
/// Any error from a write or flush names the stream (the last one wins), and
/// so does a write that takes no byte of a non-empty buffer, which is the
/// `WriteZero` failure `write_all` raises outside this wrapper. An interrupted
/// write that `write_all` retries leaves a name that is read only if the run
/// then fails, and the next failure names its own stream.
struct Watched<'a, W> {
    inner: W,
    name: &'static str,
    failed: &'a std::cell::Cell<Option<&'static str>>,
}

impl<W> Watched<'_, W> {
    fn note<T>(&self, result: io::Result<T>) -> io::Result<T> {
        if result.is_err() {
            self.failed.set(Some(self.name));
        }
        result
    }
}

impl<W: Write> Write for Watched<'_, W> {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        let result = self.inner.write(buffer);
        if matches!(result, Ok(0)) && !buffer.is_empty() {
            self.failed.set(Some(self.name));
        }
        self.note(result)
    }

    fn flush(&mut self) -> io::Result<()> {
        let result = self.inner.flush();
        self.note(result)
    }
}

/// Execute with injected collaborators: a CRL source, a diagnostic logger, or both.
///
/// The stream and exit-code contract of [`run_with_writers`] is unchanged: log
/// records go only to the supplied logger, never to `stdout` or `stderr`.
pub fn run_with_host<I, T, O, E>(
    arguments: I,
    stdout: O,
    stderr: E,
    host: Host<'_>,
) -> io::Result<u8>
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
    O: Write,
    E: Write,
{
    let output = dispatch(arguments, host);
    if matches!(output, Output::Text { stderr: true, .. }) {
        output.write(stderr)
    } else {
        output.write(stdout)
    }
}

/// Execute with an injected CRL source. The source is used only with --fetch-crls;
/// deterministic tests and offline applications can supply bounded artifacts.
pub fn run_with_crl_source<I, T, O, E>(
    arguments: I,
    stdout: O,
    stderr: E,
    source: &mut dyn rssig_engine::retrieval::CrlSource,
) -> io::Result<u8>
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
    O: Write,
    E: Write,
{
    run_with_host(
        arguments,
        stdout,
        stderr,
        Host::new().with_crl_source(source),
    )
}

enum Output {
    Json(Value, u8),
    Text {
        text: String,
        exit: u8,
        stderr: bool,
    },
}

impl Output {
    /// Write the whole output, then flush it: a writer that fails either is
    /// the caller's error (CLI candidate rule `output-stream`), never a
    /// panic or an exit code that reads as written.
    fn write(self, mut writer: impl Write) -> io::Result<u8> {
        let exit = match self {
            Self::Json(value, exit) => {
                serde_json::to_writer_pretty(&mut writer, &value).map_err(|error| {
                    io::Error::new(error.io_error_kind().unwrap_or(io::ErrorKind::Other), error)
                })?;
                writer.write_all(b"\n")?;
                exit
            }
            Self::Text { text, exit, .. } => {
                writer.write_all(text.as_bytes())?;
                exit
            }
        };
        writer.flush()?;
        Ok(exit)
    }
}

fn dispatch<I, T>(arguments: I, host: Host<'_>) -> Output
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    let cli = match Cli::try_parse_from(arguments) {
        Ok(cli) => cli,
        Err(error) => {
            return Output::Text {
                text: error.to_string(),
                exit: if error.use_stderr() { 2 } else { 0 },
                stderr: error.use_stderr(),
            };
        }
    };
    match execute(cli.command, host) {
        Ok((value, exit)) => Output::Json(value, exit),
        Err(error) => Output::Text {
            text: format!("error: {error:#}\n"),
            exit: 2,
            stderr: true,
        },
    }
}

#[cfg(test)]
mod tests {
    // The specification runner's list, shared without widening the public API.
    include!("cli/path_options.rs");

    /// CRL-039: each file has a built-in CRL source of its own, so a DNS
    /// timeout of one closes nothing for the next, whose own lookup is made and
    /// not answered by a closed source.
    #[test]
    fn a_dns_timeout_of_one_file_closes_no_source_for_the_next() {
        let path = |name: &str| format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
        let (root, file) = (path("root.der"), path("good-crl-dp-public-name.exe"));
        let arguments = [
            "rssig",
            "verify",
            "--no-system-roots",
            "--roots",
            &root,
            "--fetch-crls",
            "--time",
            "1800000000",
            &file,
            &file,
        ];
        crate::crl::DNS_HANGS.set(true);
        let mut output = Vec::new();
        super::run(arguments, &mut output).unwrap();
        crate::crl::DNS_HANGS.set(false);
        let output: serde_json::Value = serde_json::from_slice(&output).unwrap();
        for result in output["results"].as_array().unwrap() {
            let error = &result["error"];
            assert_eq!(error["code"], "crl_fetch_aborted", "{result:#}");
            let failures = error["details"]["crl_retrieval"]["failures"].to_string();
            assert!(failures.contains("CRL DNS deadline exceeded"), "{result:#}");
        }
    }

    #[test]
    fn path_options_match_the_cli_definition() {
        // Every name, alias and short form of each option whose value Clap
        // parses as a PathBuf, read from the real command rather than its source.
        let command = <super::Cli as clap::CommandFactory>::command();
        let mut declared = std::collections::BTreeSet::new();
        collect_path_options(&command, &mut declared);
        let shared: std::collections::BTreeSet<String> =
            PATH_OPTIONS.iter().map(|o| (*o).to_owned()).collect();
        assert_eq!(
            declared, shared,
            "update PATH_OPTIONS in src/cli/path_options.rs to match the CLI"
        );
    }

    /// Add the path-valued option names of `command` and of every subcommand
    /// below it, at any depth.
    fn collect_path_options(
        command: &clap::Command,
        declared: &mut std::collections::BTreeSet<String>,
    ) {
        for argument in command
            .get_arguments()
            .filter(|a| !a.is_positional())
            .filter(|a| {
                a.get_value_parser().type_id() == std::any::TypeId::of::<std::path::PathBuf>()
            })
        {
            let longs = argument
                .get_long()
                .into_iter()
                .chain(argument.get_all_aliases().into_iter().flatten());
            declared.extend(longs.map(|long| format!("--{long}")));
            let shorts = argument
                .get_short()
                .into_iter()
                .chain(argument.get_all_short_aliases().into_iter().flatten());
            declared.extend(shorts.map(|short| format!("-{short}")));
        }
        for subcommand in command.get_subcommands() {
            collect_path_options(subcommand, declared);
        }
    }

    /// The options of `command`, built, and of every subcommand below it, at
    /// any depth, that have a short form (or short alias) and take a value.
    fn short_forms_taking_a_value(command: &clap::Command) -> Vec<String> {
        fn walk(command: &clap::Command, found: &mut Vec<String>) {
            for argument in command.get_arguments().filter(|a| !a.is_positional()) {
                let has_short = argument.get_short().is_some()
                    || argument
                        .get_all_short_aliases()
                        .is_some_and(|s| !s.is_empty());
                // The built value range, not the action: a SetTrue flag given
                // `num_args = 0..=1` takes a value its action does not.
                let takes_value = argument
                    .get_num_args()
                    .expect("a built command sets num_args")
                    .takes_values();
                if has_short && takes_value {
                    found.push(format!("{} {}", command.get_name(), argument.get_id()));
                }
            }
            for subcommand in command.get_subcommands() {
                walk(subcommand, found);
            }
        }
        // Built, so Clap's own `-h` and `-V` are among the arguments walked.
        let mut command = command.clone();
        command.build();
        let mut found = Vec::new();
        walk(&command, &mut found);
        found
    }

    #[test]
    fn no_option_takes_a_value_in_a_short_form() {
        // The specification's repeat guard (tests/spec.rs, `repeated_cases`)
        // reads `--option=value` as `--option value` and splits no short form;
        // that holds only while no short form takes a value (TEST-T014).
        let found = short_forms_taking_a_value(&<super::Cli as clap::CommandFactory>::command());
        assert!(found.is_empty(), "short forms that take a value: {found:?}");
    }

    /// The arguments of `command`, built, and of every subcommand below it,
    /// positionals included, that may take a value starting with `-`, so that
    /// a bare `--` can be a value instead of the end of options.
    fn hyphen_values_allowed(command: &clap::Command) -> Vec<String> {
        fn walk(command: &clap::Command, found: &mut Vec<String>) {
            for argument in command.get_arguments() {
                if argument.is_allow_hyphen_values_set() {
                    found.push(format!("{} {}", command.get_name(), argument.get_id()));
                }
            }
            for subcommand in command.get_subcommands() {
                walk(subcommand, found);
            }
        }
        let mut command = command.clone();
        command.build();
        let mut found = Vec::new();
        walk(&command, &mut found);
        found
    }

    #[test]
    fn a_bare_double_dash_always_ends_the_options() {
        // The repeat guard (tests/spec.rs, `repeated_cases`) and the runner's
        // `classify` read every argument after `--` as a file name; that holds
        // only while no argument takes a value starting with `-` (TEST-T014).
        let found = hyphen_values_allowed(&<super::Cli as clap::CommandFactory>::command());
        assert!(
            found.is_empty(),
            "arguments that allow hyphen values: {found:?}"
        );
        let x = clap::Arg::new("x").long("x").allow_hyphen_values(true);
        let synthetic = clap::Command::new("t").subcommand(clap::Command::new("u").arg(x));
        assert_eq!(hyphen_values_allowed(&synthetic), ["u x"]);
        // A positional, and a command-level setting that only building copies
        // onto the command's arguments.
        let positional = clap::Arg::new("p").num_args(1..).allow_hyphen_values(true);
        #[allow(deprecated)]
        let command_level = clap::Command::new("w")
            .allow_hyphen_values(true)
            .arg(clap::Arg::new("v").long("v"));
        let synthetic = clap::Command::new("t")
            .subcommand(clap::Command::new("u").arg(positional))
            .subcommand(command_level);
        assert_eq!(hyphen_values_allowed(&synthetic), ["u p", "w v"]);
    }

    #[test]
    fn a_short_flag_with_an_optional_value_takes_a_value() {
        use clap::{Arg, ArgAction, Command};
        let flag = |action, num_args: Option<clap::builder::ValueRange>| {
            let arg = Arg::new("flag").short('f').long("flag").action(action);
            Command::new("t").arg(match num_args {
                Some(range) => arg.num_args(range).default_missing_value("true"),
                None => arg,
            })
        };
        // `--flag[=bool]`: a SetTrue flag that also takes an optional value.
        let optional = flag(ArgAction::SetTrue, Some((0..=1).into()));
        assert_eq!(short_forms_taking_a_value(&optional), ["t flag"]);
        let valued = flag(ArgAction::Set, None);
        assert_eq!(short_forms_taking_a_value(&valued), ["t flag"]);
        // Clap's own `-h` and `-V`, and a plain switch, take none.
        let switch = flag(ArgAction::SetTrue, None).version("1");
        assert_eq!(short_forms_taking_a_value(&switch), Vec::<String>::new());
        // Not vacuous: the walk sees Clap's own short forms.
        let mut built = switch.clone();
        built.build();
        let shorts: Vec<char> = built.get_arguments().filter_map(Arg::get_short).collect();
        assert!(shorts.contains(&'h') && shorts.contains(&'V'), "{shorts:?}");
        // A subcommand's option, at any depth.
        let nested = Command::new("t")
            .subcommand(Command::new("u").subcommand(flag(ArgAction::Set, None).name("s")));
        assert_eq!(short_forms_taking_a_value(&nested), ["s flag"]);
    }
}
