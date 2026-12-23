//! BUILD-T028: `scripts/lint-doc-tests.sh`, part of `make lint-doc`, fails on
//! a rustdoc warning in the docs of test code. The test runs it on a
//! workspace of its own, with real Cargo and rustdoc.

use std::path::Path;
use std::process::Command;

use crate::Scratch;
use crate::tasks::{read, root};

/// A workspace of two packages. Each doc comment that links a `missing_*`
/// name is one the script must report, and each `unread_*` one is in a place
/// rustdoc reads in no build.
const FILES: [(&str, &str); 7] = [
    (
        "Cargo.toml",
        "[package]\nname = \"scratch\"\nversion = \"0.0.0\"\nedition = \"2024\"\n\
         [workspace]\nmembers = [\"engine\"]\n\
         [dev-dependencies]\nhelper = { path = \"engine\" }\n\
         [[test]]\nname = \"plain\"\nharness = false\n",
    ),
    (
        "engine/Cargo.toml",
        "[package]\nname = \"helper\"\nversion = \"0.0.0\"\nedition = \"2024\"\n",
    ),
    (
        "engine/src/lib.rs",
        r#"pub struct Thing;

/// [`missing_on_a_hidden_item`]
#[doc(hidden)]
pub fn hidden() {}
"#,
    ),
    (
        "src/lib.rs",
        r#"// Outside a test module, and using a dev-dependency: only a test build
// compiles it, in the copy too.
#[test]
fn outside_a_test_module() {
    let _ = helper::Thing;
}

#[cfg(test)]
mod tests {
    use helper::Thing;

    /// [`Thing`], from a dev-dependency.
    /// [`missing_on_a_test`]
    #[test]
    fn a() {
        let _ = Thing;
        /// [`unread_in_a_body`]
        fn inner() {}
        inner();
    }

    /// [`missing_on_a_test_with_attributes`]
    #[test]
    #[should_panic]
    #[ignore]
    fn b() {
        panic!();
    }

    /// [`missing_on_a_helper`]
    fn helper() {}

    std::thread_local! {
        /// [`unread_in_a_thread_local`]
        static COUNT: u8 = const { 0 };
    }
}
"#,
    ),
    (
        "src/main.rs",
        r#"fn main() {}

#[cfg(test)]
mod tests {
    /// [`missing_in_a_binary`]
    #[test]
    fn a() {}
}
"#,
    ),
    (
        "tests/it.rs",
        r#"/// [`missing_in_an_integration_test`]
#[test] fn a() {}
"#,
    ),
    (
        "tests/plain.rs",
        r#"/// [`missing_without_a_harness`]
fn helper() {}

fn main() {
    helper()
}
"#,
    ),
];

const MISSING: [&str; 7] = [
    "missing_on_a_hidden_item",
    "missing_on_a_test",
    "missing_on_a_test_with_attributes",
    "missing_on_a_helper",
    "missing_in_a_binary",
    "missing_in_an_integration_test",
    "missing_without_a_harness",
];

/// Cargo, or the script, without what the run of this test was given for its
/// own build (a coverage run's wrapper and flags).
pub(crate) fn without_the_callers_build(mut command: Command, dir: &Path) -> Command {
    for variable in [
        "RUSTFLAGS",
        "CARGO_ENCODED_RUSTFLAGS",
        "RUSTC_WRAPPER",
        "RUSTC_WORKSPACE_WRAPPER",
        "CARGO_BUILD_TARGET",
    ] {
        command.env_remove(variable);
    }
    command
        .env("CARGO", env!("CARGO"))
        .env("CARGO_TARGET_DIR", dir.join("target"))
        .current_dir(dir);
    command
}

/// Writes [`FILES`] under `dir`, and a lockfile for them.
fn workspace(dir: &Path) {
    for (name, text) in FILES {
        write(dir, name, text);
    }
    lock(dir);
}

fn write(dir: &Path, name: &str, text: &str) {
    let path = dir.join(name);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, text).unwrap();
}

fn lock(dir: &Path) {
    let output = without_the_callers_build(Command::new(env!("CARGO")), dir)
        .args(["generate-lockfile", "--offline"])
        .output()
        .expect("cargo runs");
    assert!(output.status.success(), "{output:?}");
}

/// An executable shell script at `dir/name`.
#[cfg(unix)]
fn program(dir: &Path, name: &str, body: &str) {
    use std::os::unix::fs::PermissionsExt;
    write(dir, name, &format!("#!/bin/sh\n{body}\n"));
    std::fs::set_permissions(dir.join(name), std::fs::Permissions::from_mode(0o755)).unwrap();
}

/// The script on the workspace in `dir`, building under `target`, as a caller
/// with settings of their own would run it: `CDPATH`, flags rustdoc refuses, a
/// compiler cache (here one that is not there), and Cargo, rustc and rustdoc
/// named by paths relative to the workspace.
#[cfg(unix)]
fn script(dir: &Path, target: &Path) -> Command {
    for (name, real) in [
        ("cargo", env!("CARGO")),
        ("rustc", "rustc"),
        ("rustdoc", "rustdoc"),
    ] {
        program(
            dir,
            &format!("target/shim/{name}"),
            &format!("exec '{real}' \"$@\""),
        );
    }
    let mut command =
        without_the_callers_build(Command::new(root().join("scripts/lint-doc-tests.sh")), dir);
    command
        .env("CARGO_TARGET_DIR", target)
        .env("CDPATH", ".")
        .env("RUSTFLAGS", "-g -O -l dylib=c -lc")
        .env("RUSTC_WRAPPER", "target/shim/absent")
        .env("CARGO", "target/shim/cargo")
        .env("RUSTC", "target/shim/rustc")
        .env("RUSTDOC", "target/shim/rustdoc")
        .args(["", ""]);
    command
}

/// Whether `command` passed, and what it wrote to stderr.
#[cfg(unix)]
fn outcome(mut command: Command) -> (bool, String) {
    let output = command.output().expect("the script runs");
    let text = String::from_utf8_lossy(&output.stderr).into_owned();
    (output.status.success(), text)
}

#[cfg(unix)]
fn run(dir: &Path, target: &Path) -> (bool, String) {
    outcome(script(dir, target))
}

#[test]
#[cfg(unix)]
fn lint_doc_tests_reports_the_docs_of_test_code() {
    let scratch = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("repository-lint-doc-tests-{}", std::process::id()));
    let _remove = Scratch::new(&scratch);
    let dir = scratch.join("one");
    workspace(&dir);
    let target = Path::new("target");

    let (ok, text) = run(&dir, target);
    assert!(!ok, "broken links passed:\n{text}");
    for name in MISSING {
        assert!(
            text.contains(&format!("unresolved link to `{name}`")),
            "{name} is not reported:\n{text}"
        );
    }
    // What rustdoc reads in no build stays unread; a report here means the
    // script can now check it, and docs/testing.md says it cannot.
    assert!(!text.contains("unread_"), "{text}");
    // The script changes its copy, not the tree.
    for (name, text) in FILES {
        assert_eq!(
            std::fs::read_to_string(dir.join(name)).unwrap(),
            text,
            "{name}"
        );
    }

    // With no broken link it passes, on the same build directory.
    for (name, text) in FILES {
        let mut text = text.to_owned();
        for missing in MISSING {
            text = text.replace(&format!("[`{missing}`]"), "text");
        }
        write(&dir, name, &text);
    }
    let (ok, text) = run(&dir, target);
    assert!(ok, "the clean workspace failed:\n{text}");

    // One run at a time works in a copy.
    let copy = std::fs::read_dir(dir.join("target/lint-doc-tests"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    std::fs::create_dir(copy.join("lock")).unwrap();
    let (ok, text) = run(&dir, target);
    assert!(!ok && text.contains("another run holds"), "{text}");
    std::fs::remove_dir(copy.join("lock")).unwrap();

    // A failing listing of the sources fails the run: a file it left out
    // would keep its attributes and go unread.
    program(&dir, "target/broken/find", "exit 1");
    let mut command = script(&dir, target);
    let path = std::env::var("PATH").unwrap();
    command.env(
        "PATH",
        format!("{}:{path}", dir.join("target/broken").display()),
    );
    let (ok, text) = outcome(command);
    assert!(!ok, "{text}");

    // A module outside what the script copies, whose attributes it therefore
    // leaves, fails the run instead of passing unread.
    write(
        &dir,
        "tests/it.rs",
        "#[path = \"../shared/x.rs\"]\nmod x;\n",
    );
    write(&dir, "shared/x.rs", "");
    let (ok, text) = run(&dir, target);
    assert!(
        !ok && text.contains("shared/x.rs is outside the copy"),
        "{text}"
    );
    write(&dir, "tests/it.rs", "");

    // Another workspace sharing that build directory has a copy of its own.
    let other = scratch.join("two");
    workspace(&other);
    let (_, text) = run(&other, &dir.join("target"));
    let copies = std::fs::read_dir(dir.join("target/lint-doc-tests"))
        .unwrap()
        .count();
    assert_eq!(copies, 2, "{text}");

    // So does a member outside it.
    write(
        &dir,
        "Cargo.toml",
        &FILES[0]
            .1
            .replace("[\"engine\"]", "[\"engine\", \"extra\"]"),
    );
    write(
        &dir,
        "extra/Cargo.toml",
        "[package]\nname = \"extra\"\nversion = \"0.0.0\"\n",
    );
    write(&dir, "extra/src/lib.rs", "");
    lock(&dir);
    let (ok, text) = run(&dir, target);
    assert!(
        !ok && text.contains("extra/src/lib.rs is outside the copy"),
        "{text}"
    );
}

/// The script gives rustdoc the arguments Cargo gives rustc, which hold no
/// level of a `[lints.rustdoc]` table, so a table added to a manifest would
/// reach `cargo doc` and not the test code. A table has many spellings, so this
/// holds the manifests to no mention of rustdoc at all.
#[test]
fn no_manifest_sets_rustdoc_lints() {
    for manifest in ["Cargo.toml", "engine/Cargo.toml"] {
        assert!(
            !read(manifest).contains("rustdoc"),
            "{manifest} mentions rustdoc; scripts/lint-doc-tests.sh applies no rustdoc lint levels"
        );
    }
}
