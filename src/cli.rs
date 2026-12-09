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
    about = "Parse PE/CMS metadata or verify embedded Windows PE/MSI/MSP/CAB/NAVX/PowerShell/WSH/MSIX/AppX Authenticode and RDP signatures in pure Rust; results are JSON"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Authenticate embedded signatures with explicit trust and revocation policy.
    Verify(verify::Args),
    /// Inspect untrusted signed PE or standalone DER CMS metadata without verification.
    Parse(parse::Args),
}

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
}
