//! `fuzz/seed-exclude.txt` lists fixtures that `fuzz/seed-corpus.sh` keeps out
//! of every fuzz corpus because one input exceeds the per-input timeout under
//! the fuzz build (BUILD-T025), or because the fixture is longer than the
//! fuzz build's maximum input, which libFuzzer would cut short (LIMIT-T021).
//! Each line is a fixture's file name in `tests/fixtures/` and the reason; a
//! comment or blank line is ignored.

use std::path::Path;

/// The problems of an exclusion list: a line with no reason, a name that is
/// not a plain file name, a fixture that does not exist (per `exists`), or a
/// name listed twice.
fn problems(text: &str, exists: impl Fn(&str) -> bool) -> Vec<String> {
    let mut seen = Vec::new();
    let mut found = Vec::new();
    for (index, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let number = index + 1;
        let (name, reason) = match line.split_once(char::is_whitespace) {
            Some((name, reason)) => (name, reason.trim()),
            None => (line, ""),
        };
        if reason.is_empty() {
            found.push(format!("line {number}: `{name}` has no reason"));
        }
        if name.contains(['/', '\\', '*', '?', '[']) {
            found.push(format!("line {number}: `{name}` is not a file name"));
        } else if !exists(name) {
            found.push(format!("line {number}: fixture `{name}` does not exist"));
        }
        if seen.contains(&name) {
            found.push(format!("line {number}: `{name}` is listed twice"));
        }
        seen.push(name);
    }
    found
}

#[test]
fn every_excluded_seed_fixture_exists_and_has_a_reason() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let text = std::fs::read_to_string(root.join("fuzz/seed-exclude.txt"))
        .expect("fuzz/seed-exclude.txt is committed");
    let found = problems(&text, |name| {
        root.join("tests/fixtures").join(name).is_file()
    });
    assert!(found.is_empty(), "{}", found.join("\n"));
}

/// A fixture that would seed a target (its extension is in
/// `fuzz/targets.txt`) and is longer than the `-max_len` of the Makefile's
/// `FUZZ_FLAGS` is listed, so no seed is cut short and the largest seed stays
/// within the limit docs/fuzzing.md states.
#[test]
fn every_seed_fixture_over_the_fuzz_input_limit_is_excluded() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let makefile = std::fs::read_to_string(root.join("Makefile")).unwrap();
    let max_len: u64 = makefile
        .lines()
        .find_map(|line| line.strip_prefix("FUZZ_FLAGS ?= "))
        .and_then(|flags| {
            flags
                .split_whitespace()
                .find_map(|flag| flag.strip_prefix("-max_len="))
        })
        .expect("the Makefile sets FUZZ_FLAGS with -max_len")
        .parse()
        .unwrap();
    let targets = std::fs::read_to_string(root.join("fuzz/targets.txt")).unwrap();
    let extensions: Vec<&str> = targets
        .lines()
        .map(|line| line.split('#').next().unwrap())
        .flat_map(|line| line.split_whitespace().skip(1))
        .collect();
    let excluded = std::fs::read_to_string(root.join("fuzz/seed-exclude.txt")).unwrap();
    let excluded: Vec<&str> = excluded
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .filter_map(|line| line.split_whitespace().next())
        .collect();
    assert!(extensions.contains(&"exe"), "no seed extension read");
    let (mut oversized, mut unlisted) = (0, Vec::new());
    for entry in std::fs::read_dir(root.join("tests/fixtures")).unwrap() {
        let entry = entry.unwrap();
        let name = entry.file_name().into_string().unwrap();
        let seeds = name
            .rsplit_once('.')
            .is_some_and(|(_, extension)| extensions.contains(&extension));
        if seeds && entry.metadata().unwrap().len() > max_len {
            oversized += 1;
            if !excluded.contains(&name.as_str()) {
                unlisted.push(name);
            }
        }
    }
    // The check finds the one it was written for, so a change that stops it
    // reading the seeds fails here rather than passing on nothing.
    assert!(
        oversized > 0,
        "no seed fixture over {max_len} bytes was found"
    );
    unlisted.sort();
    assert!(
        unlisted.is_empty(),
        "fixtures over the {max_len}-byte fuzz input limit not in fuzz/seed-exclude.txt: {unlisted:?}"
    );
}

#[test]
fn an_exclusion_without_a_reason_or_a_fixture_is_reported() {
    let text = "# comment\n\nreal.exe slow\nreal.exe again\nbare.exe\nmissing.exe slow\n../x slow\na*.exe slow\n";
    let found = problems(text, |name| name != "missing.exe");
    assert_eq!(
        found,
        [
            "line 4: `real.exe` is listed twice",
            "line 5: `bare.exe` has no reason",
            "line 6: fixture `missing.exe` does not exist",
            "line 7: `../x` is not a file name",
            "line 8: `a*.exe` is not a file name",
        ]
    );
}

/// `fuzz/seed-corpus.sh` run in a scratch tree (its own copy, a stub
/// `check.sh`, one target for `exe` and `bin`, two fixtures, one excluded)
/// beside a corpus that holds a hash-named copy of the excluded fixture and a
/// different file: the script does not seed the excluded fixture, deletes the
/// copy by its bytes, keeps the other file, and `purge` alone deletes only.
#[cfg(unix)]
#[test]
fn the_seed_script_skips_and_purges_an_excluded_fixture() {
    use std::{fs, os::unix::fs::PermissionsExt, process::Command};

    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let tree = Path::new(env!("CARGO_TARGET_TMPDIR")).join("rssig-seed-exclude");
    let _ = fs::remove_dir_all(&tree);
    let (fuzz, fixtures) = (tree.join("fuzz"), tree.join("tests/fixtures"));
    let corpus = fuzz.join("corpus/t");
    for dir in [&fuzz, &fixtures, &corpus] {
        fs::create_dir_all(dir).unwrap();
    }
    fs::copy(
        root.join("fuzz/seed-corpus.sh"),
        fuzz.join("seed-corpus.sh"),
    )
    .unwrap();
    fs::write(fuzz.join("check.sh"), "#!/bin/sh\n").unwrap();
    fs::set_permissions(fuzz.join("check.sh"), fs::Permissions::from_mode(0o755)).unwrap();
    fs::write(fuzz.join("targets.txt"), "t exe bin # a target\n").unwrap();
    fs::write(
        fuzz.join("seed-exclude.txt"),
        "# comment\r\n\r\nslow.exe too slow\r\nslow.bin\ttoo",
    )
    .unwrap();
    for (name, bytes) in [
        ("slow.exe", "s"),
        ("slow.bin", "b"),
        ("low.exe", "s"),
        ("fast.bin", "g"),
    ] {
        fs::write(fixtures.join(name), bytes).unwrap();
    }
    fs::write(corpus.join("5c32hash"), "s").unwrap();
    fs::write(corpus.join("other"), "x").unwrap();
    let run = |args: &[&str]| {
        let output = Command::new("sh")
            .arg("seed-corpus.sh")
            .args(args)
            .current_dir(&fuzz)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let mut names: Vec<_> = fs::read_dir(&corpus)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    };
    assert_eq!(run(&["purge"]), ["other"]);
    fs::write(corpus.join("5c32hash"), "s").unwrap();
    assert_eq!(run(&[]), ["fast.bin", "low.exe", "other"]);

    fs::remove_file(fuzz.join("seed-exclude.txt")).unwrap();
    let missing = Command::new("sh")
        .arg("seed-corpus.sh")
        .current_dir(&fuzz)
        .output()
        .unwrap();
    assert!(
        !missing.status.success(),
        "a missing list must fail the script"
    );
    let typo = Command::new("sh")
        .args(["seed-corpus.sh", "purg"])
        .current_dir(&fuzz)
        .output()
        .unwrap();
    assert_eq!(
        typo.status.code(),
        Some(2),
        "an unknown argument must be refused"
    );
    assert!(String::from_utf8_lossy(&typo.stderr).contains("usage"));
    fs::remove_dir_all(&tree).unwrap();
}
