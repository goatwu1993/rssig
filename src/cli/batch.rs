//! Shared file I/O, ordered outcomes, and JSON command envelopes.
//! Operations receive bytes and a filename hint; this layer owns no crypto policy.
use anyhow::Result;
use rssig_engine::domain::{
    CommandName, CommandReport, ErrorCode, FileFailure, RejectedAnswer, Stage, VerificationError,
};
use serde::Serialize;
use serde_json::Value;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

/// The vocabulary of `details.io_kind` for `read_failed`
/// (docs/problems.md, `read_failed`; LIB-T020): stable `std::io::ErrorKind`s
/// that opening, inspecting and reading an input commonly gives on macOS and
/// Linux, each with its snake-case name. `IsADirectory` is listed but not
/// given for the input itself, which opens and is then `InvalidInput`.
/// Any other kind, including the ones std has not stabilized (an `EIO` is
/// `Uncategorized`) and those it adds later, is [`IO_KIND_OTHER`].
const IO_KINDS: &[(ErrorKind, &str)] = &[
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

/// The compact JSON bytes a failure result may take. A UTF-8 name is
/// counted inside it, as before `file_hex`; a name that is not UTF-8 grows
/// it by the bytes that name the input ([`InputName::failure_allowance`]),
/// so no such name, however long or escaped, displaces a read failure.
const FAILURE_REPORT_BYTES: usize = 64 * 1024;

/// `details.io_kind` for a kind outside [`IO_KINDS`].
const IO_KIND_OTHER: &str = "other";

/// The documented name of an I/O error kind, never its `Debug` text.
fn io_kind_name(kind: ErrorKind) -> &'static str {
    IO_KINDS
        .iter()
        .find(|(listed, _)| *listed == kind)
        .map_or(IO_KIND_OTHER, |(_, name)| name)
}

/// The `read_failed` error of an input that could not be read.
/// `details.os_error` is the raw OS error number, and is left out, never
/// `null`, for an error that has none (LIB-T022), such as an input refused as
/// not a regular file. (`limits::read_stream`'s refusal of a reader that
/// overclaims has none either, but a `File` never overclaims; the unit test
/// uses it to make such an error.)
fn read_failure(name: &InputName, error: &std::io::Error) -> VerificationError {
    let failure = name
        .detail(VerificationError::new(
            ErrorCode::ReadFailed,
            Stage::Input,
            // The path is in `file` and `details.file`; a third and fourth
            // copy (`message`, `detail`) could pass the failure budget for a
            // long name that is not UTF-8.
            format!("reading the input: {error}"),
        ))
        .detail("io_kind", io_kind_name(error.kind()));
    failure.detail_if_some("os_error", error.raw_os_error())
}

/// How a result names its input (CLI candidate rule `input-names`,
/// docs/cli.md): `file` is the path as text, each sequence that is not UTF-8
/// replaced by U+FFFD, and, only when the path is not UTF-8, `file_hex`
/// holds its exact bytes in lowercase hex. A path that is not UTF-8 never
/// reaches a serializer, which refuses one.
struct InputName {
    text: String,
    hex: Option<String>,
}

impl InputName {
    fn new(path: &Path) -> Self {
        let hex = path.to_str().is_none().then(|| {
            path_bytes(path)
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect()
        });
        Self {
            text: path.to_string_lossy().into_owned(),
            hex,
        }
    }

    /// The bytes `file_hex` adds to a compact JSON object, which the failure
    /// reserve grows by (the report limits count it by serializing it).
    fn extra_bytes(&self) -> usize {
        self.hex
            .as_ref()
            .map_or(0, |hex| r#","file_hex":"""#.len() + hex.len())
    }

    /// The bytes the failure reserve grows by for a name that is not UTF-8:
    /// `file` at its escaped JSON length (most control bytes take 6 bytes,
    /// `\uXXXX`, the short escapes 2, and each invalid sequence, of one or
    /// more bytes, one U+FFFD of 3) and `file_hex`, and for a
    /// `read_failed` result, which names its input in `details` too, those
    /// again. A UTF-8 name, which fit the fixed reserve before `file_hex`,
    /// gets none, so its `details.limit` stays the fixed reserve.
    fn failure_allowance(&self, read_failed: bool) -> usize {
        if self.hex.is_none() {
            return 0;
        }
        // Counting a string cannot fail; were it to, the reserve is unchanged.
        let text = super::limits::report_size(&self.text, usize::MAX).unwrap_or(0);
        let copies = if read_failed { 2 } else { 1 };
        copies * (text + self.extra_bytes())
    }

    fn detail(&self, error: VerificationError) -> VerificationError {
        error
            .detail("file", self.text.as_str())
            .detail_if_some("file_hex", self.hex.as_deref())
    }
}

/// A path's bytes: on Unix the exact bytes the OS was given; elsewhere the
/// platform's own encoding (WTF-8 on Windows, which rssig does not support).
fn path_bytes(path: &Path) -> &[u8] {
    #[cfg(unix)]
    {
        std::os::unix::ffi::OsStrExt::as_bytes(path.as_os_str())
    }
    #[cfg(not(unix))]
    {
        path.as_os_str().as_encoded_bytes()
    }
}

/// A per-file `internal_error` for a result that does not serialize, which
/// no domain report does; a report is never dropped or turned into a
/// panic or a command error for it.
/// The serializer's text is the caller's and unbounded, so it is cut to
/// [`UNSERIALIZABLE_TEXT_BYTES`], well inside the failure reserve.
fn unserializable(error: &serde_json::Error) -> VerificationError {
    let mut text = error.to_string();
    if text.len() > UNSERIALIZABLE_TEXT_BYTES {
        let mut end = UNSERIALIZABLE_TEXT_BYTES;
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        text.truncate(end);
    }
    VerificationError::new(
        ErrorCode::InternalError,
        Stage::Input,
        format!("serializing the result: {text}"),
    )
}

/// The most bytes of a serializer's error text an `internal_error` keeps.
const UNSERIALIZABLE_TEXT_BYTES: usize = 1024;

/// Why a file has no success report: an error alone, or what a verification
/// that rejected the file answers (LIMIT-T043).
pub(super) enum Refused {
    /// No verification is behind it: an unreadable file, a host limit, or a
    /// command that verifies nothing.
    Error(VerificationError),
    /// A verification rejected the file.
    Rejected(Box<RejectedAnswer>),
}

impl From<VerificationError> for Refused {
    fn from(error: VerificationError) -> Self {
        Self::Error(error)
    }
}

pub(super) fn execute<T, S: Serialize, E: Into<Refused>>(
    command: CommandName,
    files: Vec<PathBuf>,
    limits: &super::limits::Limits,
    mut operation: impl FnMut(&Path, &[u8]) -> std::result::Result<T, E>,
    success_report: impl Fn(PathBuf, Option<String>, T) -> S,
    failure_report: impl Fn(FileFailure) -> S,
) -> Result<(Value, u8)> {
    let mut success = true;
    let mut problem = None;
    let mut output = Vec::new();
    let mut input_used = 0;
    let mut report_used = 0;
    for path in files {
        let name = InputName::new(&path);
        let available = limits.max_total_input_bytes - input_used;
        let limit = limits.max_input_bytes.min(available);
        input_used += limit; // Reserve before I/O; failed reads retain their reservation.
        let result = match super::limits::read_file(&path, limit) {
            Ok((bytes, overflow)) => {
                input_used -= limit - bytes.len();
                if overflow {
                    let (resource, cap, used) = if available < limits.max_input_bytes {
                        (
                            "total_input_bytes",
                            limits.max_total_input_bytes,
                            input_used,
                        )
                    } else {
                        ("input_bytes", limits.max_input_bytes, bytes.len())
                    };
                    Err(super::limits::exceeded(resource, cap, used, 1).into())
                } else {
                    operation(&path, &bytes).map_err(Into::into)
                }
            }
            Err(error) => Err(Refused::Error(read_failure(&name, &error))),
        };
        let file = PathBuf::from(&name.text);
        // A report over a limit is refused with the limit's error alone:
        // no verification's answer stands beside it.
        let result = result.and_then(|value| -> std::result::Result<Value, Refused> {
            let report = success_report(file.clone(), name.hex.clone(), value);
            let available = limits.max_total_report_bytes - report_used;
            let cap = limits.max_report_bytes.min(available);
            // `file_hex` is a field of the report, so its size counts it.
            match super::limits::report_size(&report, cap) {
                Ok(size) => {
                    // The report serialized once already; converting it
                    // again cannot fail, but a failure is the file's.
                    let value = serde_json::to_value(report).map_err(|e| unserializable(&e))?;
                    report_used += size;
                    Ok(value)
                }
                Err(super::limits::ReportSizeError::Serialize(error)) => {
                    Err(unserializable(&error).into())
                }
                Err(super::limits::ReportSizeError::Limit(partial, requested)) => {
                    let (resource, limit, used) = if available < limits.max_report_bytes {
                        (
                            "total_report_bytes",
                            limits.max_total_report_bytes,
                            report_used + partial,
                        )
                    } else {
                        ("report_bytes", limits.max_report_bytes, partial)
                    };
                    // `file_hex` is a member of the report, so `used` is the
                    // prefix counted, and `requested` the write refused.
                    Err(super::limits::exceeded(resource, limit, used, requested).into())
                }
            }
        });
        match result {
            Ok(value) => output.push(value),
            Err(refused) => {
                success = false;
                let failure = match refused {
                    Refused::Error(error) => FileFailure::new(file, error),
                    Refused::Rejected(answer) => FileFailure::rejected(file, *answer),
                };
                let mut failure = failure.with_file_hex(name.hex.clone());
                // Reserve bounded diagnostics independently of successful reports,
                // so every input can still receive an ordered failure result.
                // The reserve, plus what naming the input takes.
                let read_failed = matches!(failure.error.code, ErrorCode::ReadFailed);
                let reserve = FAILURE_REPORT_BYTES + name.failure_allowance(read_failed);
                match super::limits::report_size(&failure, reserve) {
                    Ok(_) => {}
                    Err(super::limits::ReportSizeError::Limit(used, requested)) => {
                        let error = super::limits::exceeded(
                            "failure_report_bytes",
                            reserve,
                            used,
                            requested,
                        )
                        .detail("original_code", failure.error.code)
                        .detail("original_stage", failure.error.stage);
                        // The limit's error alone, as a report over its
                        // limit has: what the verification answered goes.
                        failure =
                            FileFailure::new(failure.file, error).with_file_hex(failure.file_hex);
                    }
                    Err(super::limits::ReportSizeError::Serialize(error)) => {
                        let error = unserializable(&error)
                            .detail("original_code", failure.error.code)
                            .detail("original_stage", failure.error.stage);
                        failure =
                            FileFailure::new(failure.file, error).with_file_hex(failure.file_hex);
                    }
                }
                let (file, file_hex, code, stage) = (
                    failure.file.clone(),
                    failure.file_hex.clone(),
                    failure.error.code,
                    failure.error.stage,
                );
                // Only the first failure supplies the root problem.
                let first = problem.is_none();
                let mut problem_of = first.then(|| failure.error.problem.as_ref().clone());
                let value = match serde_json::to_value(failure_report(failure)) {
                    Ok(value) => value,
                    // The caller's report type did not serialize: the
                    // domain `FileFailure` with this file's `internal_error`
                    // takes its place. That holds a UTF-8 name, codes,
                    // stages, text and JSON values, which always serialize;
                    // were it not to, the command fails rather than panics.
                    Err(error) => {
                        let error = unserializable(&error)
                            .detail("original_code", code)
                            .detail("original_stage", stage);
                        if first {
                            problem_of = Some(error.problem.as_ref().clone());
                        }
                        serde_json::to_value(FileFailure::new(file, error).with_file_hex(file_hex))?
                    }
                };
                if let Some(problem_of) = problem_of {
                    problem.get_or_insert(problem_of);
                }
                output.push(value);
            }
        }
    }
    Ok((
        serde_json::to_value(CommandReport::new(command, problem, output))?,
        if success { 0 } else { 1 },
    ))
}

#[cfg(test)]
mod tests;
