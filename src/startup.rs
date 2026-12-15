//! What the binary finds on its standard output before Rust's runtime starts
//! (CLI-T019; docs/cli.md, CLI candidate rule `output-stream`).
//!
//! Rust's runtime opens `/dev/null` in place of a closed standard descriptor
//! before `main`, and its `Stdout` counts a write that fails with `EBADF` as
//! written, so neither a closed stdout (`rssig ... >&-`) nor one not open for
//! writing (`rssig ... 1</dev/null`) gives `run_process` a writer error.
//! On Linux and macOS a constructor, which the loader runs before the
//! runtime, reads descriptor 1's flags and records what it found; [`stdout`]
//! hands `run_process` the lock or the reason. Elsewhere nothing is probed
//! and stdout is taken as writable.
//!
//! This is the one place the `rssig` package allows `unsafe` (the
//! constructor's link section and one `fcntl` call); `src/lib.rs` forbids it
//! and the repository check
//! `only_the_startup_probe_allows_unsafe` (`tests/repository/unsafe_scope.rs`)
//! keeps it here.

use rssig::cli::UnwritableStdout;
use std::{
    io,
    sync::atomic::{AtomicU8, Ordering},
};

/// No probe ran: a platform without one. Stdout is taken as writable.
const UNPROBED: u8 = 0;
const WRITABLE: u8 = 1;
const CLOSED: u8 = 2;
#[cfg_attr(
    not(any(test, target_os = "linux", target_os = "macos")),
    expect(dead_code, reason = "only the probe records it, and the tests read it")
)]
const NOT_FOR_WRITING: u8 = 3;

/// What the constructor found, written once before `main`.
static STDOUT_AT_START: AtomicU8 = AtomicU8::new(UNPROBED);

/// The process's stdout, or why it could not take a byte when the process
/// started.
pub fn stdout() -> Result<io::StdoutLock<'static>, UnwritableStdout> {
    reading(STDOUT_AT_START.load(Ordering::Relaxed)).map(|()| io::stdout().lock())
}

/// What a recorded state means for `run_process`.
fn reading(state: u8) -> Result<(), UnwritableStdout> {
    match state {
        UNPROBED | WRITABLE => Ok(()),
        CLOSED => Err(UnwritableStdout::Closed),
        // `NOT_FOR_WRITING`, and, failing closed, any state a later probe
        // could store without this match learning it.
        _ => Err(UnwritableStdout::NotOpenForWriting),
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
mod probe {
    use std::sync::atomic::Ordering;

    /// The constructor: an `.init_array` entry on Linux (ELF) and a
    /// `__mod_init_func` entry on macOS (Mach-O). The loader calls every
    /// entry before the C `main` that starts Rust's runtime, so descriptor 1
    /// is still as the parent left it. `#[used]` keeps the entry when nothing
    /// names it.
    // SAFETY: the entry is a plain function pointer of the C ABI, the type
    // both loaders call; the function reads one descriptor's flags and
    // stores an integer, so it needs nothing the runtime sets up later.
    #[allow(unsafe_code)]
    #[used]
    #[cfg_attr(target_os = "linux", unsafe(link_section = ".init_array"))]
    #[cfg_attr(target_os = "macos", unsafe(link_section = "__DATA,__mod_init_func"))]
    static CONSTRUCTOR: extern "C" fn() = record;

    extern "C" fn record() {
        super::STDOUT_AT_START.store(state(libc::STDOUT_FILENO), Ordering::Relaxed);
    }

    /// The state of descriptor `fd`: closed, not open for writing, or
    /// writable.
    pub(super) fn state(fd: libc::c_int) -> u8 {
        // SAFETY: `F_GETFL` takes no third argument and touches no memory;
        // on a descriptor that is not open it fails with `EBADF`.
        #[allow(unsafe_code)]
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        if flags == -1 {
            failed(std::io::Error::last_os_error().raw_os_error())
        } else {
            classify(flags)
        }
    }

    /// The state after `F_GETFL` failed with `errno`: closed for `EBADF`
    /// alone. Another failure, such as a sandbox refusing `fcntl`, says
    /// nothing about stdout, so nothing is recorded and stdout is taken as
    /// writable, as before CLI-T019, rather than called closed.
    pub(super) fn failed(errno: Option<libc::c_int>) -> u8 {
        if errno == Some(libc::EBADF) {
            super::CLOSED
        } else {
            super::UNPROBED
        }
    }

    /// The state of an open descriptor with status `flags`: writable only
    /// for the access modes `O_WRONLY` and `O_RDWR`. `O_RDONLY`, Linux's
    /// mode 3 (permission checks for `ioctl` only) and an `O_PATH`
    /// descriptor all fail a write with `EBADF`, which std's `Stdout` counts
    /// as written.
    pub(super) fn classify(flags: libc::c_int) -> u8 {
        // The kernel reports an `O_PATH` descriptor with access mode 0
        // (`O_RDONLY`), so it needs no case of its own.
        match flags & libc::O_ACCMODE {
            libc::O_WRONLY | libc::O_RDWR => super::WRITABLE,
            _ => super::NOT_FOR_WRITING,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_recorded_state_reads_as_its_reason() {
        assert_eq!(reading(UNPROBED), Ok(()));
        assert_eq!(reading(WRITABLE), Ok(()));
        assert_eq!(reading(CLOSED), Err(UnwritableStdout::Closed));
        assert_eq!(
            reading(NOT_FOR_WRITING),
            Err(UnwritableStdout::NotOpenForWriting)
        );
        assert_eq!(reading(u8::MAX), Err(UnwritableStdout::NotOpenForWriting));
    }

    /// The constructor ran before this test binary's `main` and recorded
    /// what descriptor 1 is: without the link section, or with the wrong
    /// one, the state would still be `UNPROBED`. It is compared with a probe
    /// taken now, so the test holds whatever stdout the harness was given;
    /// a closed one the runtime has since replaced with a writable
    /// `/dev/null`, so a recorded `CLOSED` is taken only when descriptor 1
    /// is `/dev/null` now (a probe that stored `CLOSED` for an open stdout
    /// fails).
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn the_constructor_ran_before_main_and_recorded_stdout() {
        let recorded = STDOUT_AT_START.load(Ordering::Relaxed);
        assert_ne!(recorded, UNPROBED);
        let now = probe::state(libc::STDOUT_FILENO);
        assert!(
            recorded == now || (recorded == CLOSED && now == WRITABLE && stdout_is_dev_null()),
            "recorded {recorded}, now {now}"
        );
    }

    /// Whether descriptor 1 is now `/dev/null`, as the runtime leaves a
    /// descriptor that was closed at start: the same device and inode.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn stdout_is_dev_null() -> bool {
        use std::os::{fd::AsFd, unix::fs::MetadataExt};
        let stdout = std::fs::File::from(io::stdout().as_fd().try_clone_to_owned().unwrap());
        let (now, null) = (
            stdout.metadata().unwrap(),
            std::fs::metadata("/dev/null").unwrap(),
        );
        (now.dev(), now.ino()) == (null.dev(), null.ino())
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn the_probe_tells_closed_unwritable_and_writable_descriptors_apart() {
        use std::{fs::OpenOptions, os::fd::AsRawFd};
        let open = |read, write| {
            OpenOptions::new()
                .read(read)
                .write(write)
                .open("/dev/null")
                .unwrap()
        };
        let (read_only, write_only, read_write) =
            (open(true, false), open(false, true), open(true, true));
        assert_eq!(probe::state(read_only.as_raw_fd()), NOT_FOR_WRITING);
        assert_eq!(probe::state(write_only.as_raw_fd()), WRITABLE);
        assert_eq!(probe::state(read_write.as_raw_fd()), WRITABLE);
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::fs::OpenOptionsExt;
            let path = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_PATH)
                .open("/dev/null")
                .unwrap();
            assert_eq!(probe::state(path.as_raw_fd()), NOT_FOR_WRITING);
        }
        // Only `EBADF` means closed.
        assert_eq!(probe::failed(Some(libc::EBADF)), CLOSED);
        for other in [Some(libc::EPERM), Some(libc::ENOSYS), None] {
            assert_eq!(probe::failed(other), UNPROBED);
        }
        // No descriptor has these numbers: a negative one, and one above
        // any open-file limit.
        assert_eq!(probe::state(-1), CLOSED);
        assert_eq!(probe::state(libc::c_int::MAX), CLOSED);
    }

    /// Every access mode, with other status flags beside it. std's
    /// `OpenOptions` cannot open a descriptor in Linux's mode 3, so it is
    /// given to `classify` as flags, spelled `O_WRONLY | O_RDWR` (3), not
    /// `O_ACCMODE`, which on musl also holds `O_PATH`.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn only_the_write_access_modes_are_writable() {
        for extra in [0, libc::O_APPEND, libc::O_NONBLOCK | libc::O_APPEND] {
            assert_eq!(probe::classify(libc::O_WRONLY | extra), WRITABLE);
            assert_eq!(probe::classify(libc::O_RDWR | extra), WRITABLE);
            assert_eq!(probe::classify(libc::O_RDONLY | extra), NOT_FOR_WRITING);
            let mode_3 = libc::O_WRONLY | libc::O_RDWR;
            assert_eq!(mode_3, 3);
            assert_eq!(probe::classify(mode_3 | extra), NOT_FOR_WRITING);
        }
        // An `O_PATH` descriptor, as `F_GETFL` reports it (also opened as one
        // in the test above).
        #[cfg(target_os = "linux")]
        assert_eq!(probe::classify(libc::O_PATH), NOT_FOR_WRITING);
    }
}
