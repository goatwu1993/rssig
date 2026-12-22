//! Host limits apply before parsing and before retaining serialized results.
use rssig_engine::{
    TrustStore,
    domain::{ErrorCode, Stage, VerificationError},
};
use serde::Serialize;
use std::{
    fs::OpenOptions,
    io::{self, Read, Write},
    path::{Path, PathBuf},
};

pub(super) const MAX_FILES: usize = 128;
pub(super) const TRUST_FILE: usize = 8 * 1024 * 1024;
pub(super) const TRUST_TOTAL: usize = 32 * 1024 * 1024;

#[derive(clap::Args)]
pub(super) struct Limits {
    /// Maximum bytes read per input (hard ceiling: 128 MiB).
    #[arg(long, default_value_t = 128 * 1024 * 1024)]
    pub max_input_bytes: usize,
    /// Maximum bytes read across the batch (hard ceiling: 512 MiB).
    #[arg(long, default_value_t = 512 * 1024 * 1024)]
    pub max_total_input_bytes: usize,
    /// Maximum compact JSON bytes per successful result (hard ceiling: 8 MiB).
    #[arg(long, default_value_t = 8 * 1024 * 1024)]
    pub max_report_bytes: usize,
    /// Maximum retained successful-result JSON bytes (hard ceiling: 32 MiB).
    #[arg(long, default_value_t = 32 * 1024 * 1024)]
    pub max_total_report_bytes: usize,
}
impl Limits {
    pub fn validate(&self, files: &[PathBuf]) -> anyhow::Result<()> {
        validate_paths(files, MAX_FILES)?;
        for (name, value, cap) in [
            ("max-input-bytes", self.max_input_bytes, 128 * 1024 * 1024),
            (
                "max-total-input-bytes",
                self.max_total_input_bytes,
                512 * 1024 * 1024,
            ),
            ("max-report-bytes", self.max_report_bytes, 8 * 1024 * 1024),
            (
                "max-total-report-bytes",
                self.max_total_report_bytes,
                32 * 1024 * 1024,
            ),
        ] {
            anyhow::ensure!(
                value > 0 && value <= cap,
                "--{name} must be between 1 and {cap}"
            );
        }
        Ok(())
    }
}
/// The most roots and CRLs a verification loads, from every source together.
pub(super) const MAX_ROOTS: usize = 4096;
pub(super) const MAX_CRLS: usize = 64;
/// The most root and CRL files a verification names, `--roots` and `--crl`
/// together, and the most of either.
pub(super) const MAX_TRUST_FILES: usize = 64;

/// Bound what the loaded store holds: root and CRL counts and their DER bytes.
pub(super) fn check_trust(trust: &TrustStore) -> anyhow::Result<()> {
    check_trust_sizes(trust.root_count(), trust.crl_count(), trust.encoded_len())
}
fn check_trust_sizes(roots: usize, crls: usize, bytes: usize) -> anyhow::Result<()> {
    anyhow::ensure!(
        roots <= MAX_ROOTS && crls <= MAX_CRLS,
        "too many loaded roots or CRLs"
    );
    anyhow::ensure!(bytes <= TRUST_TOTAL, "loaded roots/CRLs exceed 32 MiB");
    Ok(())
}
pub(super) fn validate_paths(files: &[PathBuf], count: usize) -> anyhow::Result<()> {
    anyhow::ensure!(
        files.len() <= count,
        "at most {count} file paths are allowed"
    );
    anyhow::ensure!(
        files.iter().all(|p| p.as_os_str().len() <= 4096),
        "file paths must not exceed 4096 bytes"
    );
    Ok(())
}
pub(super) fn exceeded(
    resource: &str,
    limit: usize,
    used: usize,
    requested: usize,
) -> VerificationError {
    VerificationError::new(
        ErrorCode::ResourceLimitExceeded,
        Stage::Input,
        "host resource budget exhausted",
    )
    .detail("resource", resource)
    .detail("limit", limit)
    .detail("used", used)
    .detail("requested", requested)
}

// Read only bounded chunks; neither metadata nor Read::size_hint determines allocation.
#[allow(
    clippy::indexing_slicing,
    reason = "`available` is at most the chunk's length"
)]
pub(super) fn read_stream(mut reader: impl Read, limit: usize) -> io::Result<(Vec<u8>, bool)> {
    let mut result = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        let available = (limit - result.len()).min(chunk.len());
        if available == 0 {
            let mut probe = [0];
            match reader.read(&mut probe) {
                Ok(n) => return Ok((result, n != 0)),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
        match reader.read(&mut chunk[..available]) {
            Ok(0) => return Ok((result, false)),
            // A reader that claims more than it was given breaks `Read`'s
            // contract; refuse it rather than pass `limit`.
            Ok(n) => match chunk.get(..n).filter(|_| n <= available) {
                Some(read) => result.extend_from_slice(read),
                None => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "the reader returned more bytes than it was given",
                    ));
                }
            },
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
}
pub(super) fn read_file(path: &Path, limit: usize) -> io::Result<(Vec<u8>, bool)> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NONBLOCK);
    }
    let file = options.open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "only regular files are supported",
        ));
    }
    read_stream(file, limit)
}

/// Why [`report_size`] did not count a whole report.
#[derive(Debug)]
pub(super) enum ReportSizeError {
    /// The report passes the limit: the bytes counted before the write
    /// that would have passed it, and that write's length.
    Limit(usize, usize),
    /// The report does not serialize at all.
    Serialize(serde_json::Error),
}

pub(super) fn report_size(value: &impl Serialize, limit: usize) -> Result<usize, ReportSizeError> {
    struct Count {
        used: usize,
        limit: usize,
        requested: usize,
    }
    impl Write for Count {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            if bytes.len() > self.limit - self.used {
                self.requested = bytes.len();
                return Err(io::Error::other("report limit"));
            }
            self.used += bytes.len();
            Ok(bytes.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let mut counter = Count {
        used: 0,
        limit,
        requested: 0,
    };
    match serde_json::to_writer(&mut counter, value) {
        Ok(()) => Ok(counter.used),
        // Only the counter fails a write, and only at the limit.
        Err(error) if error.is_io() => Err(ReportSizeError::Limit(counter.used, counter.requested)),
        Err(error) => Err(ReportSizeError::Serialize(error)),
    }
}

pub(super) fn read_trust(path: &Path, remaining: &mut usize) -> anyhow::Result<Vec<u8>> {
    let limit = TRUST_FILE.min(*remaining);
    let (bytes, overflow) = read_file(path, limit)?;
    *remaining -= bytes.len();
    anyhow::ensure!(
        !overflow,
        "root/CRL input exceeds host byte budget ({limit} bytes available)"
    );
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn the_loaded_store_bounds_are_inclusive() {
        assert!(check_trust_sizes(MAX_ROOTS, MAX_CRLS, TRUST_TOTAL).is_ok());
        for (roots, crls, bytes, message) in [
            (MAX_ROOTS + 1, 0, 0, "too many loaded roots or CRLs"),
            (0, MAX_CRLS + 1, 0, "too many loaded roots or CRLs"),
            (0, 0, TRUST_TOTAL + 1, "loaded roots/CRLs exceed 32 MiB"),
        ] {
            let error = check_trust_sizes(roots, crls, bytes).unwrap_err();
            assert_eq!(error.to_string(), message);
        }
        assert_eq!((MAX_ROOTS, MAX_CRLS, TRUST_TOTAL), (4096, 64, 32 << 20));
    }
    /// LIMIT-005, LIMIT-007: the defaults of the four byte limits and their
    /// ceilings, which are the same numbers (a case cannot reach 128 MiB).
    #[test]
    fn the_byte_limits_default_to_their_ceilings() {
        use clap::Parser;
        #[derive(Parser)]
        struct Probe {
            #[command(flatten)]
            limits: Limits,
        }
        let limits = Probe::parse_from(["probe"]).limits;
        let figures = [
            (limits.max_input_bytes, 128 << 20),
            (limits.max_total_input_bytes, 512 << 20),
            (limits.max_report_bytes, 8 << 20),
            (limits.max_total_report_bytes, 32 << 20),
        ];
        for (value, ceiling) in figures {
            assert_eq!(value, ceiling);
        }
        let with = |i: usize, value: usize| {
            let mut changed = Probe::parse_from(["probe"]).limits;
            *[
                &mut changed.max_input_bytes,
                &mut changed.max_total_input_bytes,
                &mut changed.max_report_bytes,
                &mut changed.max_total_report_bytes,
            ][i] = value;
            changed.validate(&[])
        };
        for (i, (_, ceiling)) in figures.into_iter().enumerate() {
            assert!(with(i, ceiling).is_ok());
            assert!(with(i, ceiling + 1).is_err());
            assert!(with(i, 0).is_err());
        }
    }
    /// TRUST-007: the case `trust-007-repeats-over-limits` reads more roots
    /// and more CRLs than the loaded store may hold, every one a repeat of
    /// the first, so it passes only because a repeat spends none of these
    /// limits. Raising a
    /// limit past what the case reads fails this test, not the case.
    #[test]
    fn the_repeat_case_reads_past_the_loaded_store_limits() {
        let root = env!("CARGO_MANIFEST_DIR");
        let read = |name: &str| std::fs::read_to_string(format!("{root}/tests/{name}")).unwrap();
        let cases: serde_json::Value = serde_json::from_str(&read("cases.json")).unwrap();
        let case = cases["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|case| case["id"] == "trust-007-repeats-over-limits")
            .unwrap();
        let command: Vec<&str> = case["command"]
            .as_array()
            .unwrap()
            .iter()
            .map(|arg| arg.as_str().unwrap())
            .collect();
        // Every object the case reads, by flag: a DER file is one object, a
        // PEM file is its blocks.
        let (mut roots, mut crls, mut files) = (Vec::new(), Vec::new(), 0);
        for pair in command.windows(2) {
            let objects = match pair[0] {
                "--roots" => &mut roots,
                "--crl" => &mut crls,
                _ => continue,
            };
            let fixture = pair[1].strip_prefix("fixtures/").unwrap();
            let bytes = std::fs::read(format!("{root}/tests/fixtures/{fixture}")).unwrap();
            // As `decode_input` does: ASCII whitespace before a PEM input.
            match std::str::from_utf8(&bytes).map(str::trim_ascii) {
                Ok(text) if text.starts_with("-----BEGIN") => objects.extend(
                    text.split("-----BEGIN")
                        .skip(1)
                        .map(|block| block.trim_ascii().as_bytes().to_vec()),
                ),
                _ => objects.push(bytes),
            }
            files += 1;
        }
        // All of one kind are one object repeated.
        for objects in [&roots, &crls] {
            assert!(objects.iter().all(|object| *object == objects[0]));
        }
        assert!(roots.len() > MAX_ROOTS, "{} roots read", roots.len());
        assert!(crls.len() > MAX_CRLS, "{} CRLs read", crls.len());
        assert!(files <= MAX_TRUST_FILES, "{files} root/CRL files");
    }
    #[test]
    fn the_cli_never_supplies_more_than_the_engine_retains() {
        // Supplied evidence over the engine's retained-byte cap (LIMIT-T004:
        // every certificate unasked) is reached only through the library:
        // the CLI loads at most what the engine retains. LIMIT-T008 tracks
        // a case for the store at the cap.
        const { assert!(TRUST_TOTAL <= rssig_engine::retrieval::MAX_TOTAL_BYTES) };
        const { assert!(MAX_CRLS <= rssig_engine::retrieval::MAX_RETAINED_CRLS) };
    }
    /// CRL-057: a CRL without nextUpdate is too large for its stand-in copy
    /// from 2^28 - 17 octets (`no_retrieved_crl_is_too_large_for_its_stand_in`
    /// in the engine); no CRL file is.
    #[test]
    fn no_crl_file_is_too_large_for_its_stand_in() {
        const { assert!(TRUST_FILE < (1 << 28) - 17) };
    }
    #[test]
    fn stream_limits_handle_growth_short_reads_and_exact_eof() {
        let (bytes, exceeded) = read_stream(io::repeat(7), 17).unwrap();
        assert_eq!(bytes, vec![7; 17]);
        assert!(exceeded);
        for size in [0, 16, 17, 18] {
            let (bytes, exceeded) = read_stream(io::Cursor::new(vec![3; size]), 17).unwrap();
            assert_eq!(bytes.len(), size.min(17));
            assert_eq!(exceeded, size > 17);
        }
        struct Growing {
            read: usize,
        }
        impl Read for Growing {
            fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
                // Content remains available as if the file grew after metadata.
                bytes[0] = 1;
                self.read += 1;
                Ok(1)
            }
        }
        // A reader that claims more bytes than its buffer is refused.
        struct Overclaiming;
        impl Read for Overclaiming {
            fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
                Ok(bytes.len() + 1)
            }
        }
        for limit in [1, 17, 9000] {
            let error = read_stream(Overclaiming, limit).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidData, "{limit}");
        }
        let mut growing = Growing { read: 0 };
        assert!(read_stream(&mut growing, 17).unwrap().1);
        assert_eq!(growing.read, 18);
    }
    #[test]
    fn report_count_rejects_without_allocating_encoded_output() {
        let Err(ReportSizeError::Limit(used, requested)) = report_size(&"x".repeat(1000), 20)
        else {
            panic!("expected the limit");
        };
        assert!(used <= 20);
        assert!(requested > 20 - used);
        assert_eq!(report_size(&"abc", 5).unwrap(), 5);
    }
    #[cfg(unix)]
    #[test]
    fn nonregular_inputs_are_rejected_before_reading() {
        for path in [
            Path::new("/dev/zero"),
            Path::new(env!("CARGO_MANIFEST_DIR")),
        ] {
            let error = read_file(path, 10).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        }
    }
    #[test]
    fn trust_reads_share_the_allowance() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/root.der");
        let mut remaining = std::fs::metadata(&path).unwrap().len() as usize;
        assert!(!read_trust(&path, &mut remaining).unwrap().is_empty());
        assert_eq!(remaining, 0);
        assert!(read_trust(&path, &mut remaining).is_err());
    }
}
