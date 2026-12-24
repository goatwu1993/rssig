//! BUILD-T060: `scripts/toolchain-check.sh`, which `make quick` runs last,
//! says when the toolchain is older than the newest stable, which CI installs,
//! and when it cannot tell. It fails nothing and installs nothing. Each test
//! stands scripts of its own in for Cargo and rustup.

#![cfg(unix)]

use std::{path::PathBuf, process::Command};

use crate::tasks::root;

const CARGO: &str = "echo \"cargo $*\" >>calls\n\
    case $1 in clippy) printf '%s\\n' \"$CLIPPY_SAYS\" ;; *) printf '%s\\n' \"$CARGO_SAYS\" ;; esac\n";
const RUSTUP: &str = "echo \"rustup $* limit=${RUSTUP_DOWNLOAD_TIMEOUT-unset} retries=${RUSTUP_MAX_RETRIES-unset} color=${RUSTUP_TERM_COLOR-unset}\" >>calls\n\
    printf '%s\\n' \"$RUSTUP_SAYS\"\nexit \"$RUSTUP_STATUS\"\n";

/// A directory with the two stand-ins, where the script is run.
struct Stand {
    dir: PathBuf,
}

impl Drop for Stand {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl Stand {
    fn new(name: &str) -> Self {
        let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("toolchain-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("cargo"), CARGO).unwrap();
        std::fs::write(dir.join("rustup"), RUSTUP).unwrap();
        Self { dir }
    }

    /// The script, with stand-ins that say this. They are run through `sh`,
    /// so no test executes a file another thread still has open.
    /// Cargo's Clippy is the one of the same release unless a test sets
    /// `CLIPPY_SAYS`.
    fn command(&self, cargo: &str, rustup: &str, status: i32) -> Command {
        let minor = cargo.split('.').nth(1).unwrap_or_default();
        let mut command = Command::new(root().join("scripts/toolchain-check.sh"));
        command
            .current_dir(&self.dir)
            .env("CARGO", "sh cargo")
            .env("RUSTUP", "sh rustup")
            .env("CARGO_SAYS", cargo)
            .env("CLIPPY_SAYS", clippy(minor))
            .env("RUSTUP_SAYS", rustup)
            .env("RUSTUP_STATUS", status.to_string())
            .env_remove("RUSTUP_DOWNLOAD_TIMEOUT")
            .env_remove("RUSTUP_MAX_RETRIES")
            .env_remove("RUSTUP_TERM_COLOR");
        command
    }

    fn calls(&self) -> Vec<String> {
        let calls = std::fs::read_to_string(self.dir.join("calls")).unwrap_or_default();
        calls.lines().map(str::to_owned).collect()
    }
}

/// What the script says: on stderr alone, with exit status 0.
fn said(command: &mut Command) -> String {
    let output = command.output().expect("the script runs");
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert_eq!(output.status.code(), Some(0), "{stderr}");
    assert_eq!(String::from_utf8_lossy(&output.stdout), "");
    stderr
}

fn cargo(version: &str) -> String {
    format!("cargo {version} (c980f4866 2026-06-30)")
}

fn clippy(minor: &str) -> String {
    format!("clippy 0.1.{minor} (2d8144b788 2026-07-07)")
}

/// `rustup check` as rustup 1.29 prints it, with a line for rustup itself.
fn up_to_date(stable: &str) -> String {
    format!(
        "stable-x86_64-unknown-linux-gnu - up to date: {stable} (4fe83d837 2026-12-22)\n\
         rustup - up to date: 1.29.2"
    )
}

fn update(from: &str, to: &str) -> String {
    format!(
        "stable-x86_64-unknown-linux-gnu - update available: {from} (2d8144b78 2026-07-07) -> \
         {to} (4fe83d837 2026-12-22)\nrustup - update available: 1.29.2 -> 1.30.0"
    )
}

fn older(mine: &str, stable: &str) -> String {
    format!(
        "toolchain: Rust {mine} is older than stable {stable}, which CI's Lint job installs: \
         what passes here may fail in CI.\n\
         toolchain: run `rustup update stable`; where this note stays, run \
         `RUSTUP_TOOLCHAIN=stable make quick` with `~/.cargo/bin` first in `PATH`.\n"
    )
}

#[test]
fn a_toolchain_older_than_the_newest_stable_is_named() {
    let stand = Stand::new("older");
    for (mine, rustup, status, stable) in [
        // Compared as numbers: 97 is before 101.
        ("1.97.0", update("1.97.0", "1.101.0"), 100, "1.101.0"),
        ("1.101.0", update("1.101.0", "1.101.1"), 100, "1.101.1"),
        // Another toolchain is the active one, and stable needs no update.
        ("1.97.0", up_to_date("1.101.0"), 0, "1.101.0"),
        // A nightly or a beta comes before the release with its numbers.
        ("1.101.0-nightly", up_to_date("1.101.0"), 0, "1.101.0"),
        ("1.101.0-beta.3", up_to_date("1.101.0"), 0, "1.101.0"),
        // As older rustup releases word it.
        (
            "1.70.0",
            "stable-aarch64-apple-darwin - Update available : 1.70.0 (90c541806 2023-05-31) -> \
             1.71.0 (8ede3aae2 2023-07-12)"
                .to_owned(),
            0,
            "1.71.0",
        ),
    ] {
        assert_eq!(
            said(&mut stand.command(&cargo(mine), &rustup, status)),
            older(mine, stable),
            "{mine} {rustup}"
        );
    }
}

/// Cargo looks for Clippy in `$CARGO_HOME/bin` before `PATH`, so another
/// install's older Clippy can run under a Cargo that is new enough.
#[test]
fn a_clippy_older_than_the_newest_stable_is_named_under_a_newer_cargo() {
    let stand = Stand::new("clippy");
    let mut command = stand.command(&cargo("1.101.0"), &up_to_date("1.101.0"), 0);
    command.env("CLIPPY_SAYS", clippy("97"));
    assert_eq!(
        said(&mut command),
        older("1.101.0", "1.101.0").replace("Rust 1.101.0 is", "Clippy of Rust 1.97 is")
    );
    // As new a Clippy under a newer Cargo is no older than stable.
    let mut command = stand.command(&cargo("1.103.0-nightly"), &up_to_date("1.101.0"), 0);
    command.env("CLIPPY_SAYS", clippy("101"));
    assert_eq!(said(&mut command), "");
}

#[test]
fn a_toolchain_as_new_as_the_newest_stable_gets_no_note() {
    let stand = Stand::new("new");
    for mine in ["1.101.0", "1.102.0", "1.103.0-nightly"] {
        assert_eq!(
            said(&mut stand.command(&cargo(mine), &up_to_date("1.101.0"), 0)),
            "",
            "{mine}"
        );
    }
}

#[test]
fn a_toolchain_that_cannot_be_compared_is_said_so() {
    let stand = Stand::new("unknown");
    let no_stable = "toolchain: not compared with the stable CI installs (`rustup check` names \
                     no stable): CI's Clippy may fail what this one passes.\n";
    // No answer, as with no network, and only another channel installed.
    for (rustup, status) in [
        ("error: could not download file", 1),
        (
            "nightly-x86_64-unknown-linux-gnu - up to date: 1.103.0-nightly (0123abc 2026-12-23)",
            0,
        ),
    ] {
        assert_eq!(
            said(&mut stand.command(&cargo("1.97.0"), rustup, status)),
            no_stable,
            "{rustup}"
        );
    }
    // No rustup, as with Homebrew's Rust.
    let mut command = stand.command(&cargo("1.97.0"), "", 0);
    command.env("RUSTUP", "no-such-rustup");
    assert_eq!(said(&mut command), no_stable);
    assert_eq!(
        said(&mut stand.command("error: no such toolchain", &up_to_date("1.101.0"), 0)),
        "toolchain: not compared with the stable CI installs (`cargo --version` gives no \
         version): CI's Clippy may fail what this one passes.\n"
    );
    let mut command = stand.command(&cargo("1.101.0"), &up_to_date("1.101.0"), 0);
    command.env("CLIPPY_SAYS", "error: no such command: `clippy`");
    assert_eq!(
        said(&mut command),
        "toolchain: not compared with the stable CI installs (`cargo clippy --version` gives no \
         version): CI's Clippy may fail what this one passes.\n"
    );
}

/// The script asks and changes nothing, and rustup's own limits keep a
/// network that does not answer from holding `make quick`. A caller's own
/// limits stand. A caller's colour does not: it would hide the stable
/// toolchain's line.
#[test]
fn the_toolchain_is_only_asked_about_and_the_download_is_limited() {
    let stand = Stand::new("calls");
    said(&mut stand.command(&cargo("1.97.0"), &update("1.97.0", "1.101.0"), 100));
    assert_eq!(
        stand.calls(),
        [
            "cargo --version",
            "cargo clippy --version",
            "rustup check limit=10 retries=0 color=never"
        ]
    );
    let stand = Stand::new("own-limits");
    let mut command = stand.command(&cargo("1.101.0"), &up_to_date("1.101.0"), 0);
    command
        .env("RUSTUP_DOWNLOAD_TIMEOUT", "3")
        .env("RUSTUP_MAX_RETRIES", "2")
        .env("RUSTUP_TERM_COLOR", "always");
    said(&mut command);
    assert_eq!(
        stand.calls(),
        [
            "cargo --version",
            "cargo clippy --version",
            "rustup check limit=3 retries=2 color=never"
        ]
    );
}
