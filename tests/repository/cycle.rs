//! BUILD-T022: the commands a session types after each edit (`make help`,
//! `make quick`) stay what docs/testing.md ("Development cycle") says:
//!
//! 1. every target the Makefile lists has a help text on its rule line, and
//!    `make help` prints them, `help` and `quick` first;
//! 2. `make quick` checks only with commands `make lint` (most of CI's lint
//!    jobs) runs, besides the repository tests, so with CI's toolchain a check
//!    that passes it cannot fail CI's lint for a reason it checks, and it ends with the note that says
//!    when the toolchain is older than CI's (BUILD-T060), which checks nothing;
//! 3. bare `make` runs the tests, not the listing.

use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
    process::Command,
};

/// The repository root, which is the root package's directory.
fn root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
}

fn read(path: &str) -> String {
    std::fs::read_to_string(root().join(path)).unwrap_or_else(|error| panic!("{path}: {error}"))
}

/// The phony targets of a Makefile, from its `.PHONY:` lines.
fn phony_targets(makefile: &str) -> BTreeSet<String> {
    makefile
        .lines()
        .filter_map(|line| line.strip_prefix(".PHONY:"))
        .flat_map(str::split_whitespace)
        .map(str::to_owned)
        .collect()
}

/// The targets with a `## ` help text on their rule line, as `make help`
/// prints them, with the text.
fn help_lines(makefile: &str) -> BTreeMap<String, String> {
    makefile
        .lines()
        .filter_map(|line| {
            let (rule, help) = line.rsplit_once("## ")?;
            let (target, _) = rule.split_once(':')?;
            let target = target.trim();
            (!target.is_empty() && target.chars().all(|c| c.is_ascii_lowercase() || c == '-'))
                .then(|| (target.to_owned(), help.trim().to_owned()))
        })
        .collect()
}

/// Phony targets that are no command a session types: helpers of another
/// target, each with the reason.
const NO_HELP: [(&str, &str); 7] = [
    ("check-coverage-tools", "a part of coverage"),
    ("check-fuzz-tools", "a part of fuzz"),
    ("check-mutants-tools", "a part of mutants"),
    ("fuzz-build", "a part of fuzz and fuzz-cmin"),
    ("fuzz-check", "a part of fuzz-lint"),
    ("fuzz-purge", "a part of fuzz-cmin"),
    ("fuzz-seed", "a part of fuzz"),
];

/// What is wrong with a Makefile's help: a phony target with no help text
/// and not listed in [`NO_HELP`], a help text on a target that is not phony,
/// a listed helper that is gone or has help after all, or an empty text.
fn help_problems(makefile: &str) -> Vec<String> {
    let phony = phony_targets(makefile);
    let help = help_lines(makefile);
    let mut problems = Vec::new();
    for target in &phony {
        let listed = NO_HELP.iter().any(|(name, _)| name == target);
        if !help.contains_key(target) && !listed {
            problems.push(format!(
                "`make {target}` has no `## ` help text and is not listed in NO_HELP"
            ));
        }
        if help.contains_key(target) && listed {
            problems.push(format!("`make {target}` is in NO_HELP and has help text"));
        }
    }
    for (target, text) in &help {
        if !phony.contains(target) {
            problems.push(format!("`make {target}` has help text and is not phony"));
        }
        if text.is_empty() {
            problems.push(format!("`make {target}` has an empty help text"));
        }
    }
    for (name, _) in NO_HELP {
        if !phony.contains(name) {
            problems.push(format!(
                "NO_HELP lists `make {name}`, which the Makefile lacks"
            ));
        }
    }
    problems
}

#[test]
fn every_listed_target_has_a_help_line() {
    let makefile = read("Makefile");
    let problems = help_problems(&makefile);
    assert!(problems.is_empty(), "{}", problems.join("\n"));
    assert!(help_lines(&makefile).len() > 10);
    #[cfg(unix)]
    {
        let output = Command::new("make")
            .args(["-s", "--no-print-directory", "help"])
            .current_dir(root())
            .env_remove("MAKEFLAGS")
            .env_remove("MAKELEVEL")
            .env_remove("MFLAGS")
            .env_remove("GNUMAKEFLAGS")
            // Files make reads first must not displace the Makefile.
            .env("MAKEFILES", "/dev/null")
            .output()
            .expect("make runs");
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let printed: Vec<String> = String::from_utf8(output.stdout)
            .unwrap()
            .lines()
            .filter_map(|line| line.split_whitespace().next().map(str::to_owned))
            .collect();
        let problems = printed_problems(&printed, &help_lines(&makefile));
        assert!(problems.is_empty(), "{}", problems.join("\n"));
    }
}

#[test]
fn a_target_without_help_or_with_stray_help_is_reported() {
    let makefile = ".PHONY: a b c fuzz-seed\na: ## Does a\n\ttrue\nb:\n\ttrue\nc: ## \n\ttrue\nfuzz-seed: ## Seeds\n\ttrue\nd: ## Not phony\n\ttrue\n";
    let problems = help_problems(makefile);
    for expected in [
        "`make b` has no `## ` help text and is not listed in NO_HELP",
        "`make fuzz-seed` is in NO_HELP and has help text",
        "`make d` has help text and is not phony",
        "NO_HELP lists `make check-coverage-tools`, which the Makefile lacks",
    ] {
        assert!(
            problems.contains(&expected.to_owned()),
            "{expected}: {problems:?}"
        );
    }
    // An empty text after the marker is reported.
    assert!(
        problems.contains(&"`make c` has an empty help text".to_owned()),
        "{problems:?}"
    );
}

/// The commands of `make <target>` (a dry run with Cargo as `echo`), in order.
#[cfg(unix)]
pub(crate) fn dry_run(target: &str) -> Vec<String> {
    dry_run_with(target, &[])
}

/// The same with these variables, `NAME=value`, on make's command line.
#[cfg(unix)]
fn dry_run_with(target: &str, variables: &[&str]) -> Vec<String> {
    let output = Command::new("make")
        .args(["-n", "-s", "--no-print-directory", "CARGO=echo", target])
        .args(variables)
        .current_dir(root())
        .env_remove("MAKEFLAGS")
        .env_remove("MAKELEVEL")
        .env_remove("MFLAGS")
        .env_remove("GNUMAKEFLAGS")
        .env_remove("MAKEFILES")
        // What the caller asks of `make mutants`.
        .env_remove("MUTANTS_BASE")
        .env_remove("MUTANTS_FILE")
        .env_remove("MUTANTS_FLAGS")
        .output()
        .expect("make runs");
    assert!(
        output.status.success(),
        "make -n {target}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .filter(|line| !line.trim_start().starts_with('#'))
        .map(str::to_owned)
        .collect()
}

/// TEST-T057: `make lint` reads the compiled engine's decoders and
/// encoders of names, and
/// the target's filter selects both tests, so a renamed module cannot pass by
/// running none.
#[test]
#[cfg(unix)]
fn lint_checks_the_compiled_decoders_of_names() {
    let command = r#"echo test --locked --config 'profile.test.package."*".opt-level=0' --test repository name_decoders:: -- --ignored"#;
    assert_eq!(dry_run("lint-decoders"), [command]);
    assert!(
        dry_run("lint").iter().any(|line| line == command),
        "make lint does not run lint-decoders"
    );
    let makefile = std::fs::read_to_string(root().join("Makefile")).unwrap();
    assert!(
        makefile
            .lines()
            .any(|line| line == "\t$(MAKE) --no-print-directory lint-decoders"),
        "the lint rule does not run lint-decoders on a line that ignores no error"
    );
    let output = Command::new(std::env::current_exe().unwrap())
        .args(["name_decoders::", "--ignored", "--list"])
        .output()
        .expect("the test binary runs");
    let listed = String::from_utf8(output.stdout).unwrap();
    let tests: Vec<&str> = listed
        .lines()
        .filter_map(|line| line.strip_suffix(": test"))
        .collect();
    assert_eq!(
        tests,
        [
            "name_decoders::each_spelling_that_decodes_or_encodes_a_name_is_found_in_compiled_code",
            "name_decoders::the_compiled_engine_decodes_and_encodes_a_name_only_where_listed",
        ]
    );
}

/// `make mutants` (BUILD-T035) selects its run with what the caller names, and
/// says how to install the tool when it is missing.
#[test]
#[cfg(unix)]
fn mutants_selects_the_run() {
    let run = crate::mutants::RUN;
    let named = [
        "MUTANTS_BASE=release",
        "MUTANTS_FILE=src/a.rs src/b.rs",
        "MUTANTS_FLAGS=--shard 0/4",
    ];
    for (variables, passed) in [
        (
            &[][..],
            "MUTANTS_BASE='origin/main' MUTANTS_FILE='' MUTANTS_FLAGS=''",
        ),
        (
            &named,
            "MUTANTS_BASE='release' MUTANTS_FILE='src/a.rs src/b.rs' MUTANTS_FLAGS='--shard 0/4'",
        ),
    ] {
        let command = format!(
            "{passed} echo test --locked --test repository {run} -- --ignored --exact --nocapture"
        );
        let commands = dry_run_with("mutants", variables);
        assert_eq!(commands.last(), Some(&command));
    }
    // A Cargo that has no `mutants` command.
    let output = Command::new("make")
        .args(["-s", "--no-print-directory", "mutants", "CARGO=false"])
        .current_dir(root())
        .env_remove("MAKEFLAGS")
        .env_remove("MAKELEVEL")
        .env_remove("MFLAGS")
        .env_remove("GNUMAKEFLAGS")
        .env_remove("MAKEFILES")
        .output()
        .expect("make runs");
    assert!(!output.status.success());
    let said = String::from_utf8(output.stdout).unwrap();
    assert!(
        said.contains("cargo install cargo-mutants --version "),
        "{said}"
    );
}

/// BUILD-T054: `make break-conditions` selects the run, so a renamed test
/// cannot pass by running none.
#[test]
#[cfg(unix)]
fn break_conditions_selects_the_run() {
    let name = "break_conditions::each_condition_of_a_changed_check_is_taken_out";
    assert_eq!(
        dry_run("break-conditions"),
        [format!(
            "echo test --locked --test repository {name} -- --ignored --exact --nocapture"
        )]
    );
    let output = Command::new(std::env::current_exe().unwrap())
        .args([name, "--ignored", "--exact", "--list"])
        .output()
        .expect("the test binary runs");
    let listed = String::from_utf8(output.stdout).unwrap();
    assert!(
        listed.lines().any(|line| line == format!("{name}: test")),
        "{listed}"
    );
}

/// The note `make quick` ends with (BUILD-T060).
const TOOLCHAIN_NOTE: &str = "CARGO=\"echo\" scripts/toolchain-check.sh";

/// The commands `make quick` must keep: formatting of the five crates,
/// lockfile drift, the repository tests, Clippy and the toolchain note.
const QUICK_NEEDS: [&str; 12] = [
    "echo fmt --check",
    "echo fmt --check --manifest-path fuzz/Cargo.toml",
    "echo fmt --check --manifest-path limbo/Cargo.toml",
    "echo fmt --check --manifest-path pkits/Cargo.toml",
    "echo fmt --check --manifest-path references/Cargo.toml",
    "./fuzz/check.sh",
    "scripts/lockfile-drift.sh limbo",
    "scripts/lockfile-drift.sh pkits",
    "scripts/lockfile-drift.sh references",
    "echo test --locked --test repository",
    "echo clippy --all-targets --locked -- -D warnings",
    TOOLCHAIN_NOTE,
];

/// The commands of [`QUICK_NEEDS`] that `quick` lacks.
fn quick_missing(quick: &[String]) -> Vec<&'static str> {
    QUICK_NEEDS
        .iter()
        .copied()
        .filter(|needed| !quick.iter().any(|c| c == needed))
        .collect()
}

/// The commands of `quick` that `lint` does not run.
fn quick_extra(quick: &[String], lint: &BTreeSet<String>) -> Vec<String> {
    quick
        .iter()
        .filter(|c| !lint.contains(*c))
        .cloned()
        .collect()
}

/// What is wrong with `make help`'s output against the help texts of the
/// Makefile: a target printed that has none, one with a text not printed, or
/// `help` and `quick` not first.
fn printed_problems(printed: &[String], help: &BTreeMap<String, String>) -> Vec<String> {
    let mut problems = Vec::new();
    if printed.len() < 2 || printed[..2] != ["help", "quick"] {
        problems.push("`make help` does not print `help` and `quick` first".to_owned());
    }
    for target in printed {
        if !help.contains_key(target) {
            problems.push(format!(
                "`make help` prints `{target}`, which has no help text"
            ));
        }
    }
    for target in help.keys() {
        if !printed.contains(target) {
            problems.push(format!("`make help` does not print `{target}`"));
        }
    }
    problems
}

#[test]
fn a_help_listing_that_differs_from_the_help_texts_is_reported() {
    let help: BTreeMap<String, String> = [("help", "a"), ("quick", "b"), ("lint", "c")]
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .into();
    let list = |names: &[&str]| names.iter().map(|n| (*n).to_owned()).collect::<Vec<_>>();
    assert_eq!(
        printed_problems(&list(&["help", "quick", "lint"]), &help),
        Vec::<String>::new()
    );
    assert_eq!(
        printed_problems(&list(&["quick", "help", "lint"]), &help),
        ["`make help` does not print `help` and `quick` first"]
    );
    assert_eq!(
        printed_problems(&list(&["help", "quick", "extra"]), &help),
        [
            "`make help` prints `extra`, which has no help text",
            "`make help` does not print `lint`"
        ]
    );
}

/// `make quick` runs the repository tests and the toolchain note, and otherwise
/// only what `make lint` runs, so the fast check and CI's lint jobs do not drift
/// apart. The note comes after Clippy, which it is about.
#[cfg(unix)]
#[test]
fn quick_runs_only_what_lint_runs_besides_the_repository_tests() {
    let lint: BTreeSet<String> = dry_run("lint").into_iter().collect();
    let quick = dry_run("quick");
    // Formatting, drift and Clippy are all still there: a `quick` that dropped
    // one would pass the comparison below.
    let missing = quick_missing(&quick);
    assert!(
        missing.is_empty(),
        "make quick lacks {missing:?}: {quick:?}"
    );
    // A dropped command is found.
    let mut fewer = quick.clone();
    fewer.retain(|c| c != "scripts/lockfile-drift.sh pkits");
    assert_eq!(quick_missing(&fewer), ["scripts/lockfile-drift.sh pkits"]);
    assert_eq!(quick.last().map(String::as_str), Some(TOOLCHAIN_NOTE));
    assert_eq!(
        quick_extra(&quick, &lint),
        ["echo test --locked --test repository", TOOLCHAIN_NOTE],
        "make quick runs something make lint does not"
    );
    // A command lint lacks is found.
    let mut more = quick.clone();
    more.push("echo doc --no-deps".to_owned());
    assert_eq!(
        quick_extra(&more, &lint),
        [
            "echo test --locked --test repository",
            TOOLCHAIN_NOTE,
            "echo doc --no-deps"
        ]
    );
}

/// Bare `make` runs the tests, as it did before `make help` became the first
/// rule of the Makefile: a session that types it must not get a listing and a
/// zero status with nothing run.
#[cfg(unix)]
#[test]
fn bare_make_runs_the_tests() {
    let output = Command::new("make")
        .args(["-n", "-s", "--no-print-directory", "CARGO=echo"])
        .current_dir(root())
        .env_remove("MAKEFLAGS")
        .env_remove("MAKELEVEL")
        .env_remove("MFLAGS")
        .env_remove("GNUMAKEFLAGS")
        .env_remove("MAKEFILES")
        .output()
        .expect("make runs");
    assert!(output.status.success());
    assert_eq!(
        String::from_utf8(output.stdout).unwrap().trim(),
        "echo test --locked"
    );
}

/// `make lint` documents the workspace with rustdoc warnings denied, with
/// and without the private items: a public item linking a private one warns
/// only in the first, a link that resolves to nothing in the second too. It
/// documents each reduced feature set as well, and the failure of any of it
/// fails `lint` (BUILD-T023).
#[test]
#[cfg(unix)]
fn lint_checks_the_documentation_without_warnings() {
    let lint = dry_run("lint");
    for private in ["", " --document-private-items"] {
        let expected = format!(
            "RUSTDOCFLAGS=\"-D warnings\" echo doc --no-deps --locked --workspace --all-features{private}"
        );
        assert!(
            lint.iter().any(|command| command.trim() == expected),
            "make lint does not run `{expected}`"
        );
    }
    // A stand-in Cargo that logs the rustdoc flags and arguments of each
    // call and fails the one whose arguments hold `$STUB_FAIL`. A dry run
    // would print the loops unexpanded.
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("repository-lint-doc-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let _remove = crate::Scratch::new(&dir);
    let cargo = dir.join("cargo");
    crate::stand_in(
        &cargo,
        "#!/bin/sh\nprintf '%s|%s|%s\\n' \"$RUSTDOCFLAGS\" \"${CARGO_ENCODED_RUSTDOCFLAGS:-}\" \"$*\"\nif [ -n \"${STUB_FAIL:-}\" ]; then case \"$*\" in *\"$STUB_FAIL\"*) exit 101 ;; esac; fi\n",
    );
    let run = |fail: &str| -> (bool, Vec<String>) {
        let output = Command::new("make")
            .args(["-s", "--no-print-directory", "lint-doc"])
            .arg(format!("CARGO={}", cargo.display()))
            .current_dir(root())
            .env_remove("MAKEFLAGS")
            .env_remove("MAKELEVEL")
            .env_remove("MFLAGS")
            .env_remove("GNUMAKEFLAGS")
            .env_remove("MAKEFILES")
            .env_remove("LINT_SET_FILE")
            // Where the test-docs script copies the tree (BUILD-T028).
            .env("CARGO_TARGET_DIR", dir.join("target"))
            .env("STUB_FAIL", fail)
            // The caller's own flags, which must not replace `-D warnings`.
            .env("RUSTDOCFLAGS", "--cfg=caller")
            .env("CARGO_ENCODED_RUSTDOCFLAGS", "--cfg=caller")
            .output()
            .expect("make runs");
        let lines = String::from_utf8(output.stdout)
            .unwrap()
            .lines()
            .filter(|line| !line.starts_with("lint-doc: "))
            .map(str::to_owned)
            .collect();
        (output.status.success(), lines)
    };
    let (ok, calls) = run("");
    assert!(ok);
    let (checks, calls): (Vec<String>, Vec<String>) =
        calls.into_iter().partition(|call| call.contains("|check "));
    // Every documentation call denies warnings, whatever the caller's flags.
    assert!(
        calls
            .iter()
            .all(|call| call.starts_with("-D warnings||doc --no-deps --locked ")),
        "{calls:#?}"
    );
    // The reduced sets are those `lint-features` lints: the engine's host
    // sets of `scripts/package-features.txt` and `verify`, the application's
    // three.
    let file = std::fs::read_to_string(root().join("scripts/package-features.txt")).unwrap();
    let mut engine_sets: Vec<String> = file
        .lines()
        .filter_map(|line| line.strip_prefix("host"))
        .filter_map(|rest| rest.split_whitespace().next())
        .map(str::to_owned)
        .collect();
    engine_sets.push("verify".to_owned());
    assert!(engine_sets.len() > 2, "no host set read");
    let mut expected: Vec<String> = engine_sets
        .iter()
        .map(|set| {
            let features = if set == "-" { String::new() } else { format!(" --features {set}") };
            format!(
                "-D warnings||doc --no-deps --locked -p rssig-engine --document-private-items --no-default-features{features}"
            )
        })
        .collect();
    for set in ["crl-fetch", "system-roots", "cli"] {
        expected.push(format!(
            "-D warnings||doc --no-deps --locked -p rssig --document-private-items --no-default-features --features {set}"
        ));
    }
    assert_eq!(calls[2..], expected[..], "the reduced sets documented");
    // Then the test code (BUILD-T028): every target of the workspace with
    // every feature, and of each package under the same reduced sets.
    let mut expected = vec!["--workspace --all-features".to_owned()];
    expected.extend(engine_sets.iter().map(|set| {
        let features = if set == "-" {
            String::new()
        } else {
            format!(" --features {set}")
        };
        format!("-p rssig-engine --no-default-features{features}")
    }));
    for set in ["crl-fetch", "system-roots", "cli"] {
        expected.push(format!("-p rssig --no-default-features --features {set}"));
    }
    let checked: Vec<&str> = checks
        .iter()
        .map(|call| {
            call.split_once("|check --locked --all-targets --keep-going ")
                .unwrap_or_else(|| panic!("{call}"))
                .1
        })
        .collect();
    assert_eq!(checked, expected, "the test code checked");
    // It fails, running nothing, when it reads no host set.
    let output = Command::new("make")
        .args([
            "-s",
            "--no-print-directory",
            "lint-doc",
            "LINT_SET_FILE=/dev/null",
        ])
        .arg(format!("CARGO={}", cargo.display()))
        .current_dir(root())
        .env_remove("MAKEFLAGS")
        .env_remove("MAKELEVEL")
        .env_remove("MFLAGS")
        .env_remove("GNUMAKEFLAGS")
        .env_remove("MAKEFILES")
        .output()
        .expect("make runs");
    assert!(!output.status.success());
    // (The first two calls, the workspace runs, come before the guard.)
    assert_eq!(String::from_utf8(output.stdout).unwrap().lines().count(), 2);
    // A failing set fails the target and stops it there, in either loop.
    for (failing, last) in [
        ("--features msi,appx", "--features msi,appx"),
        ("--features system-roots", "--features system-roots"),
        // ... and in the test code's runs.
        ("--keep-going --workspace", "--workspace --all-features"),
        (
            "--keep-going -p rssig --no-default-features --features system-roots",
            "--features system-roots",
        ),
    ] {
        let (ok, calls) = run(failing);
        assert!(!ok, "{failing} did not fail lint-doc");
        assert!(
            calls.last().is_some_and(|call| call.ends_with(last)),
            "{failing}: {calls:#?}"
        );
    }
    // ... and a failure fails `lint`: the recursive line ignores no error
    // (a leading `-` is dropped by a dry run, so the Makefile is read), and a
    // developer's own flags cannot replace `-D warnings`.
    let makefile = std::fs::read_to_string(root().join("Makefile")).unwrap();
    assert!(
        makefile
            .lines()
            .any(|line| line == "\t$(MAKE) --no-print-directory lint-doc"),
        "the lint rule does not run lint-doc on a line that ignores no error"
    );
    assert!(
        makefile
            .lines()
            .filter(|line| line.contains("RUSTDOCFLAGS=\"-D warnings\""))
            .all(|line| line.starts_with("\tRUSTDOCFLAGS=") || line.starts_with("\t\t")),
        "a doc command ignores its error or does not start with RUSTDOCFLAGS"
    );
    assert!(
        makefile
            .lines()
            .any(|line| line == "unexport CARGO_ENCODED_RUSTDOCFLAGS"),
        "CARGO_ENCODED_RUSTDOCFLAGS is not unexported, so it can replace -D warnings"
    );
}
