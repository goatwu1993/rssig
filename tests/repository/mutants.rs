//! BUILD-T035: `make mutants` runs cargo-mutants over the functions a branch
//! changes and lists the mutants no test catches (docs/testing.md, "Mutants
//! of the changed functions").
//!
//! cargo-mutants changes the product code of both packages, one place at a
//! time, in copies of the tree, and runs the tests on each. Its own
//! `--in-diff` goes by the mutant's own lines and those beside a removal. This
//! takes every mutant of a function the branch touches, the functions nested in
//! it included: a condition can lose its test through a change to the line
//! above it.
//!
//! Each mutant meets the quick tests before the slow ones (BUILD-T081):
//! cargo-mutants calls `scripts/mutants-cargo.sh` for `cargo`.
//!
//! The run is an ignored test, so that nothing else needs cargo-mutants.

use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsString,
    fmt::Write as _,
    path::{Path, PathBuf},
    process::Command,
    time::SystemTime,
};

/// The run, by its name in this test target.
#[cfg(unix)]
pub(crate) const RUN: &str = "mutants::the_mutants_of_each_changed_function_are_tried";

/// Test targets that read the repository's files, not what the product code
/// does: a mutant they fail on is caught by its spelling.
const NOT_RUN: [&str; 2] = ["manifest", "repository"];

/// Modules of tests, which cargo-mutants takes for product code: it leaves
/// out `#[cfg(test)]` and not `#[cfg(all(test, ...))]`.
const TEST_MODULES: [&str; 2] = ["**/tests.rs", "**/tests/**"];

/// From how many seconds a test is slow. A mutant left meets every test either
/// way, so a low bound costs it nothing.
const SLOW_SECONDS: &str = "0.5";

/// How a flag of the caller starts with which the tests are not divided.
const UNDIVIDED: [&str; 7] = [
    // A filter of the caller's, to which the slow names would add tests.
    "--cargo-test-arg",
    "--cargo-arg",
    "--config",
    // No unchanged copy to time the tests on.
    "--baseline",
    // A limit taken from the first build, which the timing would lengthen.
    "--build-timeout",
    // No `cargo test`.
    "--check",
    "--test-tool",
];

/// Whether each mutant meets the quick tests and then the slow ones. Behind
/// `--` are arguments of `cargo test`, a filter say; `-C` is `--cargo-arg`,
/// and can stand behind other letters, as in `-vC`.
fn divided(flags: &[String]) -> bool {
    !flags.iter().any(|flag| {
        let letters = flag.starts_with('-') && !flag.starts_with("--") && flag.contains('C');
        flag == "--" || letters || UNDIVIDED.iter().any(|start| flag.starts_with(start))
    })
}

/// Lines of a file's new text, first and last. A removal lies between two
/// lines and is no line itself.
#[derive(Debug, PartialEq)]
enum Change {
    Lines(usize, usize),
    RemovedAfter(usize),
}

impl Change {
    fn touches(&self, first: usize, last: usize) -> bool {
        match *self {
            Self::Lines(from, to) => from <= last && first <= to,
            Self::RemovedAfter(line) => first <= line && line < last,
        }
    }
}

/// The changes of each file, by its new path, in the output of `git diff -U0`.
fn changes(diff: &str) -> BTreeMap<String, Vec<Change>> {
    let mut found: BTreeMap<String, Vec<Change>> = BTreeMap::new();
    let mut file = "";
    let mut lines = diff.lines();
    while let Some(line) = lines.next() {
        if let Some(path) = line.strip_prefix("+++ ") {
            // A tab ends a path with a blank in it.
            file = path.strip_prefix("b/").unwrap_or(path).trim_end();
        } else if let Some(hunk) = line.strip_prefix("@@ -") {
            let mut ranges = hunk.split(' ').map(range);
            let (Some(Some((_, removed))), Some(Some((first, added)))) =
                (ranges.next(), ranges.next())
            else {
                panic!("not a hunk of git diff: {line}");
            };
            found.entry(file.to_owned()).or_default().push(match added {
                0 => Change::RemovedAfter(first),
                _ => Change::Lines(first, first + added - 1),
            });
            // Past the hunk's lines, since one can itself start with `+++ `.
            // A `\ No newline` among them ends its file, and what it leaves
            // over is behind the next file's header.
            lines.by_ref().take(removed + added).for_each(drop);
        }
    }
    found
}

/// `12,3` or `12` of a hunk's header, with its sign or without: the first
/// line and how many.
fn range(text: &str) -> Option<(usize, usize)> {
    let text = text.trim_start_matches(['-', '+']);
    let (first, count) = text.split_once(',').unwrap_or((text, "1"));
    Some((first.parse().ok()?, count.parse().ok()?))
}

/// What this reads of a mutant in `cargo mutants --list --json`.
#[derive(Deserialize)]
struct Mutant {
    /// With its file, line and column, which make it the mutant's own.
    name: String,
    file: String,
    span: Span,
    /// None for a mutant of a constant, say.
    function: Option<Function>,
}

#[derive(Deserialize)]
struct Function {
    span: Span,
}

#[derive(Deserialize)]
struct Span {
    start: Place,
    end: Place,
}

#[derive(Deserialize)]
struct Place {
    line: usize,
}

impl Mutant {
    /// The first and last line of its function, or of itself outside one.
    fn lines(&self) -> (usize, usize) {
        let span = self
            .function
            .as_ref()
            .map_or(&self.span, |function| &function.span);
        (span.start.line, span.end.line)
    }
}

/// The lines, by file, of the functions the changes touch, each whole, and of
/// the touched mutants outside one.
fn touched<'a>(
    mutants: &'a [Mutant],
    changes: &BTreeMap<String, Vec<Change>>,
) -> BTreeMap<&'a str, BTreeSet<usize>> {
    let mut found: BTreeMap<&str, BTreeSet<usize>> = BTreeMap::new();
    for mutant in mutants {
        let (first, last) = mutant.lines();
        let changes = changes.get(&mutant.file).map_or(&[][..], Vec::as_slice);
        if changes.iter().any(|change| change.touches(first, last)) {
            found.entry(&mutant.file).or_default().extend(first..=last);
        }
    }
    found
}

/// The names of the mutants that stand on these lines: those of the functions
/// and of the functions nested in them.
fn standing_on<'a>(mutants: &'a [Mutant], lines: &BTreeMap<&str, BTreeSet<usize>>) -> Vec<&'a str> {
    mutants
        .iter()
        .filter(|mutant| {
            let mut own = mutant.span.start.line..=mutant.span.end.line;
            lines
                .get(mutant.file.as_str())
                .is_some_and(|lines| own.any(|line| lines.contains(&line)))
        })
        .map(|mutant| mutant.name.as_str())
        .collect()
}

/// A diff that adds these lines of these files, for `--in-diff`, which then
/// keeps each mutant that stands on one. `--re` with the mutants' names would
/// not do: cargo-mutants 27.1.0 keeps every mutant that deletes a field of a
/// struct expression, whatever `--re` says.
fn adding(lines: &BTreeMap<&str, BTreeSet<usize>>, read: impl Fn(&str) -> String) -> String {
    let mut diff = String::new();
    for (file, numbers) in lines {
        // The tab ends the path, which can hold a blank.
        diff += &format!("--- a/{file}\t\n+++ b/{file}\t\n");
        let text = read(file);
        let text: Vec<&str> = text.lines().collect();
        let numbers: Vec<usize> = numbers.iter().copied().collect();
        let mut added = 0;
        for run in numbers.chunk_by(|line, next| line + 1 == *next) {
            // Where the run stands in the old text, which lacks every line
            // added so far.
            let old = run[0] - 1 - added;
            diff += &format!("@@ -{old},0 +{},{} @@\n", run[0], run.len());
            for line in run {
                diff += &format!("+{}\n", text[line - 1]);
            }
            added += run.len();
        }
    }
    diff
}

/// What this reads of `cargo metadata --no-deps`.
#[derive(Deserialize)]
struct Metadata {
    packages: Vec<Package>,
}

#[derive(Deserialize)]
struct Package {
    targets: Vec<Target>,
}

#[derive(Deserialize)]
struct Target {
    name: String,
    kind: Vec<String>,
}

/// The targets `cargo test` runs on each mutant: the unit tests of both
/// packages and each test target but those of [`NOT_RUN`].
fn test_targets(metadata: &Metadata) -> Vec<String> {
    let mut arguments = vec!["--lib".to_owned(), "--bins".to_owned()];
    arguments.extend(
        metadata
            .packages
            .iter()
            .flat_map(|package| &package.targets)
            .filter(|target| target.kind == ["test"] && !NOT_RUN.contains(&target.name.as_str()))
            .map(|target| format!("--test={}", target.name)),
    );
    arguments
}

/// Whether a status of cargo-mutants is that of a run that tried each mutant,
/// or what stopped it.
fn finished(status: Option<i32>) -> Result<(), &'static str> {
    match status {
        // Each caught, some not, some timed out.
        Some(0 | 2 | 3) => Ok(()),
        Some(4) => Err("a test fails, or the tests do not build, with nothing changed"),
        _ => Err("cargo-mutants could not make the run"),
    }
}

/// One call of `make mutants`.
struct Run<'a> {
    /// The checkout whose code is mutated.
    root: &'a Path,
    /// Where the diff given to cargo-mutants, its lists and its logs go.
    output: &'a Path,
    cargo: String,
    /// cargo-mutants, called by itself: `cargo mutants` would name Cargo's own
    /// path in `CARGO`, whatever the caller set.
    tool: String,
    /// `MUTANTS_BASE`.
    base: String,
    /// `MUTANTS_FILE`.
    files: Vec<String>,
    /// `MUTANTS_FLAGS`.
    flags: Vec<String>,
}

impl Run<'_> {
    /// A program at the root, which reads the repository there: a git hook, say,
    /// names another in the first three variables, and the others change what
    /// `--unified` and `*.rs` mean.
    fn program(&self, name: &str, arguments: &[&str]) -> Command {
        let mut command = Command::new(name);
        command
            .args(arguments)
            .current_dir(self.root)
            .env_remove("GIT_DIR")
            .env_remove("GIT_WORK_TREE")
            .env_remove("GIT_INDEX_FILE")
            .env_remove("GIT_DIFF_OPTS")
            .env_remove("GIT_LITERAL_PATHSPECS")
            .env_remove("GIT_GLOB_PATHSPECS")
            .env_remove("GIT_NOGLOB_PATHSPECS")
            .env_remove("GIT_ICASE_PATHSPECS")
            .env("PATH", path_with_cargo_bin());
        command
    }

    /// What a program prints when run at the root; it must succeed.
    fn printed(&self, program: &str, arguments: &[&str]) -> String {
        let output = self
            .program(program, arguments)
            .output()
            .unwrap_or_else(|error| panic!("{program}: {error}"));
        assert!(
            output.status.success(),
            "{program} {arguments:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).expect("the output is UTF-8")
    }

    /// What git prints, a path outside ASCII as it is.
    fn git(&self, arguments: &[&str]) -> String {
        self.printed(
            "git",
            &[&["-c", "core.quotePath=false"], arguments].concat(),
        )
    }

    /// The changes of the working tree since the branch left the base, an
    /// untracked file being all new.
    fn branch_changes(&self) -> BTreeMap<String, Vec<Change>> {
        let left = self.git(&["merge-base", &self.base, "HEAD"]);
        let mut found = changes(&self.git(&[
            "diff",
            "--unified=0",
            "--inter-hunk-context=0",
            "--find-renames",
            "--no-ext-diff",
            "--no-textconv",
            "--text",
            "--no-color",
            "--dst-prefix=b/",
            left.trim(),
            "--",
            "*.rs",
        ]));
        let untracked = ["ls-files", "--others", "--exclude-standard", "--", "*.rs"];
        for file in self.git(&untracked).lines() {
            found.insert(file.to_owned(), vec![Change::Lines(1, usize::MAX)]);
        }
        found
    }

    /// The mutants cargo-mutants has for these arguments.
    fn listed(&self, selection: &[String]) -> Vec<Mutant> {
        let mut arguments = vec!["mutants", "--list", "--json"];
        arguments.extend(selection.iter().map(String::as_str));
        let list = self.printed(&self.tool, &arguments);
        // With `--in-diff` and nothing left to list, the tool prints nothing.
        if list.trim().is_empty() {
            return Vec::new();
        }
        serde_json::from_str(&list).expect("a list of mutants")
    }

    fn metadata(&self) -> Metadata {
        let arguments = ["metadata", "--no-deps", "--locked", "--format-version=1"];
        serde_json::from_str(&self.printed(&self.cargo, &arguments)).expect("cargo's metadata")
    }

    /// The file with the names of the slow tests, below the [`Run::key`] of
    /// the run that timed them. `scripts/mutants-cargo.sh` writes it before the
    /// first mutant, when `mutants.out` is that run's too. Nothing else does:
    /// another run may be using both.
    fn slow_tests(&self) -> PathBuf {
        self.output.join("slow-tests.txt")
    }

    /// What decides which mutants a test catches: the files, the variables and
    /// the tools. A run that was stopped goes on when it is the same.
    fn key(&self) -> String {
        // The tool leaves out the caught mutants before it cuts the shards,
        // so a shard that went on would hold others.
        let shard = self.flags.iter().any(|flag| flag.starts_with("--shard"));
        let Some(files) = self.files_digest().filter(|_| !shard) else {
            return format!("only {} {:?}", std::process::id(), SystemTime::now());
        };
        let asked = format!(
            "{:?}",
            (
                files,
                &self.base,
                &self.files,
                &self.flags,
                self.printed(&self.tool, &["mutants", "--version"]),
                self.printed(&self.cargo, &["-vV"]),
            )
        );
        hex(&Sha256::digest(asked))
    }

    /// Of every file git does not ignore, which are those a copy has, by its
    /// path, kind and content. None outside a repository.
    fn files_digest(&self) -> Option<String> {
        let arguments = [
            "ls-files",
            "-z",
            "--cached",
            "--others",
            "--exclude-standard",
        ];
        let listed = self.program("git", &arguments).output().ok()?;
        if !listed.status.success() {
            return None;
        }
        let listed = String::from_utf8(listed.stdout).expect("paths are UTF-8");
        let files: BTreeSet<&str> = listed.split_terminator('\0').collect();
        let mut digest = Sha256::new();
        for file in files {
            let path = self.root.join(file);
            let (kind, content) = match std::fs::symlink_metadata(&path) {
                Ok(metadata) if metadata.is_symlink() => (
                    "link".to_owned(),
                    format!("{:?}", std::fs::read_link(&path).unwrap()).into_bytes(),
                ),
                Ok(metadata) if metadata.is_file() => (
                    format!("{:?}", metadata.permissions()),
                    std::fs::read(&path).unwrap(),
                ),
                Ok(_) => ("directory".to_owned(), Vec::new()),
                // Removed, and still in the index.
                Err(_) => ("none".to_owned(), Vec::new()),
            };
            digest.update(format!("{:?}", (file, kind, Sha256::digest(content))));
        }
        Some(hex(&digest.finalize()))
    }

    /// Makes the run and says what came of it, or what stopped it.
    fn make(&self) -> Result<String, String> {
        let Some(mut command) = self.command()? else {
            return Ok(format!(
                "no function that has a mutant differs from {}",
                self.base
            ));
        };
        let status = command
            .status()
            .map_err(|error| format!("{}: {error}", self.tool))?;
        // Made to its end, or with a test that fails for a reason the key does
        // not hold: the next one starts afresh.
        if let Some(0 | 2 | 3 | 4) = status.code() {
            let _ = std::fs::remove_file(self.slow_tests());
        }
        let lists = self.output.join("mutants.out");
        finished(status.code())
            .map_err(|problem| format!("{problem} ({status}); logs: {}", lists.display()))?;
        Ok(format!("lists and logs: {}", lists.display()))
    }

    /// The call of cargo-mutants, none when the branch changes no function, or
    /// why there is nothing to run.
    fn command(&self) -> Result<Option<Command>, String> {
        if self.flags.iter().any(|flag| flag == "--iterate") {
            return Err(
                "a stopped run goes on by itself; `--iterate` would also leave out what was caught \
                 before a change"
                    .to_owned(),
            );
        }
        let mut selection = vec!["--workspace".to_owned()];
        selection.extend(TEST_MODULES.map(|glob| format!("--exclude={glob}")));
        selection.extend(self.files.iter().map(|file| format!("--file={file}")));
        let mutants = self.listed(&selection);
        for file in &self.files {
            if !mutants.iter().any(|mutant| mutant.file == *file) {
                return Err(format!(
                    "cargo-mutants has no mutant of {file}, read as a path from the root"
                ));
            }
        }
        // No git then either, which a source archive has not.
        if mutants.is_empty() {
            return Ok(None);
        }
        if self.files.is_empty() {
            let lines = touched(&mutants, &self.branch_changes());
            if lines.is_empty() {
                return Ok(None);
            }
            let read = |file: &str| std::fs::read_to_string(self.root.join(file)).unwrap();
            let diff = self.output.join("functions.diff");
            std::fs::write(&diff, adding(&lines, read)).unwrap();
            selection.push(format!("--in-diff={}", diff.display()));
            // How the tool reads the diff is its own to say.
            let kept = self.listed(&selection);
            let kept: Vec<&str> = kept.iter().map(|mutant| mutant.name.as_str()).collect();
            let chosen = standing_on(&mutants, &lines);
            if kept != chosen {
                return Err(format!(
                    "cargo-mutants would try {kept:#?}, and the changed functions have {chosen:#?}"
                ));
            }
        }
        let narrowed: Vec<String> = selection.iter().chain(&self.flags).cloned().collect();
        if self.listed(&narrowed).is_empty() {
            return Err(format!("{:?} leaves no mutant to try", self.flags));
        }
        let key = self.key();
        let slow_tests = self.slow_tests();
        let timed = std::fs::read_to_string(&slow_tests).unwrap_or_default();
        let goes_on = timed.lines().next() == Some(key.as_str());
        if goes_on {
            println!(
                "going on with the run that was stopped; to start afresh, remove {}",
                slow_tests.display()
            );
        }
        let targets = test_targets(&self.metadata());
        // The tool's own file can set what those flags do.
        let configured = self.root.join(".cargo/mutants.toml").exists();
        let timed_targets = match divided(&self.flags) && !configured {
            true => targets.join(" "),
            false => String::new(),
        };
        let mut command = Command::new(&self.tool);
        command
            .arg("mutants")
            .args(goes_on.then_some("--iterate"))
            .args(&selection)
            .arg(format!("--output={}", self.output.display()))
            // The copies leave out the reference clones and the builds of the
            // detached crates.
            .arg("--gitignore=true")
            // cargo-mutants tests the mutated package alone before it changes
            // anything, whatever `--test-workspace` says, so a test of the
            // other package that fails by itself would seem to catch every
            // mutant. Cargo takes `--workspace` over the `--package` it is
            // given.
            .args(["--cargo-arg=--locked", "--cargo-arg=--workspace"])
            .args(
                targets
                    .iter()
                    .map(|target| format!("--cargo-test-arg={target}")),
            )
            .args(&self.flags)
            .current_dir(self.root)
            .env("PATH", path_with_cargo_bin())
            .env("CARGO", self.root.join("scripts/mutants-cargo.sh"))
            .env("MUTANTS_CARGO", &self.cargo)
            .env("MUTANTS_TARGETS", timed_targets)
            .env("MUTANTS_SLOW", slow_tests)
            .env("MUTANTS_KEY", key)
            .env("MUTANTS_SLOW_SECONDS", SLOW_SECONDS)
            // Under each copy, both what Cargo builds and what it keeps while
            // building: one directory for the copies of two jobs, which the
            // caller's environment or Cargo's configuration can name, would
            // mix their builds.
            .env("CARGO_TARGET_DIR", "target")
            .env("CARGO_BUILD_BUILD_DIR", "target");
        Ok(Some(command))
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut text, byte| {
        let _ = write!(text, "{byte:02x}");
        text
    })
}

/// `PATH`, and behind it where `cargo install` puts a program, in which Cargo
/// looks for its subcommands too.
fn path_with_cargo_bin() -> OsString {
    let path = std::env::var_os("PATH").unwrap_or_default();
    let home = std::env::var_os("CARGO_HOME")
        .map(PathBuf::from)
        .or_else(|| Some(Path::new(&std::env::var_os("HOME")?).join(".cargo")));
    let directories = std::env::split_paths(&path).chain(home.map(|home| home.join("bin")));
    std::env::join_paths(directories).unwrap_or(path)
}

/// The run the variables of `make mutants` ask for, of this checkout.
fn asked(output: &Path, variable: impl Fn(&str) -> Option<String>) -> Run<'_> {
    let words = |name: &str| -> Vec<String> {
        let text = variable(name).unwrap_or_default();
        text.split_whitespace().map(str::to_owned).collect()
    };
    Run {
        root: Path::new(env!("CARGO_MANIFEST_DIR")),
        output,
        cargo: std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_owned()),
        tool: "cargo-mutants".to_owned(),
        base: words("MUTANTS_BASE")
            .pop()
            .unwrap_or_else(|| "origin/main".to_owned()),
        files: words("MUTANTS_FILE"),
        flags: words("MUTANTS_FLAGS"),
    }
}

#[test]
#[ignore = "needs cargo-mutants and runs the tests once a mutant; `make mutants` runs it"]
fn the_mutants_of_each_changed_function_are_tried() {
    // Named by a test, whose run must not end one that was stopped here.
    let output = std::env::var_os("MUTANTS_OUTPUT").map_or_else(
        || Path::new(env!("CARGO_TARGET_TMPDIR")).join("mutants"),
        PathBuf::from,
    );
    std::fs::create_dir_all(&output).unwrap();
    let run = asked(&output, |name| std::env::var(name).ok());
    match run.make() {
        Ok(says) => println!("{says}"),
        Err(problem) => panic!("{problem}"),
    }
}

/// A mutant of `src/a.rs` with the lines of its function and its own.
fn mutant(name: &str, function: Option<(usize, usize)>, own: (usize, usize)) -> Mutant {
    let span = |(first, last)| Span {
        start: Place { line: first },
        end: Place { line: last },
    };
    Mutant {
        name: name.to_owned(),
        file: "src/a.rs".to_owned(),
        span: span(own),
        function: function.map(|lines| Function { span: span(lines) }),
    }
}

#[test]
fn the_mutants_of_a_touched_function_are_chosen() {
    let mutants = [
        mutant("constant", None, (3, 3)),
        mutant("first", Some((10, 20)), (12, 12)),
        mutant("second", Some((21, 30)), (22, 29)),
        mutant("outer", Some((40, 50)), (41, 41)),
        mutant("nested", Some((43, 46)), (44, 44)),
    ];
    let names =
        |diff: &str| -> Vec<&str> { standing_on(&mutants, &touched(&mutants, &changes(diff))) };
    for (hunk, expected) in [
        // A line above, at each end of, inside and below a function; the
        // mutant's own line, 12, is none of them.
        ("@@ -9 +9 @@\n-a\n+b", &[][..]),
        ("@@ -10 +10 @@\n-a\n+b", &["first"]),
        ("@@ -15 +15 @@\n-a\n+b", &["first"]),
        ("@@ -20 +20 @@\n-a\n+b", &["first"]),
        ("@@ -30 +30 @@\n-a\n+b", &["second"]),
        ("@@ -31 +31 @@\n-a\n+b", &[]),
        // Lines across two functions, and around one.
        ("@@ -19,0 +20,2 @@\n+a\n+b", &["first", "second"]),
        (
            "@@ -20,0 +21,11 @@\n+\n+\n+\n+\n+\n+\n+\n+\n+\n+\n+",
            &["second"],
        ),
        // Lines removed before, inside, between and after functions.
        ("@@ -10,2 +9,0 @@\n-a\n-b", &[]),
        ("@@ -11 +10,0 @@\n-a", &["first"]),
        ("@@ -20 +19,0 @@\n-a", &["first"]),
        ("@@ -21,3 +20,0 @@\n-a\n-b\n-c", &[]),
        ("@@ -31 +30,0 @@\n-a", &[]),
        // A function with the one nested in it, and that one with its outer.
        ("@@ -48 +48 @@\n-a\n+b", &["outer", "nested"]),
        ("@@ -44 +44 @@\n-a\n+b", &["outer", "nested"]),
        // A constant by its own lines.
        ("@@ -3 +3 @@\n-a\n+b", &["constant"]),
        ("@@ -4 +4 @@\n-a\n+b", &[]),
    ] {
        let diff = format!("--- a/src/a.rs\n+++ b/src/a.rs\n{hunk}\n");
        assert_eq!(names(&diff), expected, "{hunk}");
    }
    let elsewhere = "--- a/src/b.rs\n+++ b/src/b.rs\n@@ -15 +15 @@\n-a\n+b\n";
    assert!(names(elsewhere).is_empty());
}

#[test]
fn the_diff_given_to_the_tool_adds_the_lines() {
    let lines = BTreeMap::from([("src/a.rs", BTreeSet::from([1, 3, 4, 5, 7]))]);
    let read = |file: &str| {
        assert_eq!(file, "src/a.rs");
        "one\ntwo\nthree\nfour\nfive\nsix\nseven\n".to_owned()
    };
    assert_eq!(
        adding(&lines, read),
        "--- a/src/a.rs\t\n+++ b/src/a.rs\t\n@@ -0,0 +1,1 @@\n+one\n\
         @@ -1,0 +3,3 @@\n+three\n+four\n+five\n@@ -2,0 +7,1 @@\n+seven\n"
    );
}

/// A repository whose branch changes `first` in a commit and `last` in the
/// working tree, moves a file and holds an untracked one; main has gone on and
/// changed `other`. `cargo` in it answers from files.
#[cfg(unix)]
mod scratch {
    use super::*;
    use std::{ffi::OsStr, os::unix::process::ExitStatusExt as _};

    /// `first` on lines 1 to 3, `other` on 5 to 7 and `last` on 9 to 11.
    const SOURCE: &str = "fn first() {\n    1;\n}\n\nfn other() {\n    2;\n}\n\n\
                          fn last() {\n    3;\n}\n";
    const STAND_IN: &str = "#!/bin/sh\ncase \"$*\" in\n\
        metadata*) cat metadata.json ;;\n\
        'mutants --version' | -vV) cat version ;;\n\
        *--in-diff=*--none*|*--file=*--none*) ;;\n\
        *--in-diff=*--empty*|*--file=*--empty*) echo '[]' ;;\n\
        *--in-diff=*) cat kept.json ;;\n\
        *) cat listed.json ;;\nesac\n";

    fn git(root: &Path, arguments: &[&str]) {
        let status = Command::new("git")
            .args(arguments)
            .current_dir(root)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_AUTHOR_NAME", "a")
            .env("GIT_AUTHOR_EMAIL", "a@example.invalid")
            .env("GIT_COMMITTER_NAME", "a")
            .env("GIT_COMMITTER_EMAIL", "a@example.invalid")
            .env_remove("GIT_DIR")
            .env_remove("GIT_WORK_TREE")
            .env_remove("GIT_INDEX_FILE")
            .status()
            .expect("git runs");
        assert!(status.success(), "git {arguments:?}");
    }

    /// The JSON of mutants of `src/a.rs`: the name, and the first and last
    /// line of the function, which stand for the mutant's own too.
    fn json(mutants: &[(&str, usize, usize)]) -> String {
        let mutants: Vec<serde_json::Value> = mutants
            .iter()
            .map(|(name, first, last)| {
                let span = serde_json::json!({"start": {"line": first}, "end": {"line": last}});
                serde_json::json!({
                    "name": name, "file": "src/a.rs", "span": span, "function": {"span": span}
                })
            })
            .collect();
        serde_json::to_string(&mutants).unwrap()
    }

    fn repository(root: &Path) {
        let commit = |text: &str| {
            std::fs::write(root.join("src/a.rs"), text).unwrap();
            git(root, &["add", "src"]);
            git(root, &["commit", "-q", "-m", "a"]);
        };
        std::fs::create_dir_all(root.join("src")).unwrap();
        git(root, &["init", "-q", "-b", "main"]);
        // A developer's settings, each of which gives another reading where it
        // is obeyed; the first joins the branch's two changes in one hunk.
        for (name, value) in [
            ("diff.interHunkContext", "9"),
            ("color.diff", "always"),
            ("diff.mnemonicPrefix", "true"),
            ("diff.external", "false"),
            ("diff.renames", "false"),
            ("diff.rust.textconv", "false"),
            ("diff.rust.binary", "true"),
        ] {
            git(root, &["config", name, value]);
        }
        std::fs::create_dir_all(root.join(".git/info")).unwrap();
        std::fs::write(root.join(".git/info/attributes"), "*.rs diff=rust\n").unwrap();
        std::fs::write(root.join("src/old.rs"), SOURCE).unwrap();
        // Text to git, and no UTF-8, as some fixtures are.
        std::fs::write(root.join("src/a.txt"), b"\xff\n").unwrap();
        commit(SOURCE);
        git(root, &["checkout", "-q", "-b", "branch"]);
        git(root, &["mv", "src/old.rs", "src/moved.rs"]);
        let committed = SOURCE.replace("1;", "10;");
        commit(&committed);
        git(root, &["checkout", "-q", "main"]);
        commit(&SOURCE.replace("2;", "20;"));
        git(root, &["checkout", "-q", "branch"]);
        std::fs::write(root.join("src/a.rs"), committed.replace("3;", "30;")).unwrap();
        std::fs::write(root.join("src/a.txt"), b"\xfe\n").unwrap();
        std::fs::write(root.join("src/ß.rs"), "fn new() {}\n").unwrap();
        std::fs::write(root.join(".gitignore"), "ignored.rs\n").unwrap();
        std::fs::write(root.join("src/ignored.rs"), "fn ignored() {}\n").unwrap();
        let all = [("first", 1, 3), ("other", 5, 7), ("last", 9, 11)];
        std::fs::write(root.join("listed.json"), json(&all)).unwrap();
        std::fs::write(root.join("kept.json"), json(&[all[0], all[2]])).unwrap();
        std::fs::write(
            root.join("metadata.json"),
            r#"{"packages": [
                {"targets": [{"name": "a", "kind": ["lib"]}, {"name": "spec", "kind": ["test"]}]},
                {"targets": [{"name": "manifest", "kind": ["test"]}]}
            ]}"#,
        )
        .unwrap();
        std::fs::write(root.join("version"), "1\n").unwrap();
        crate::stand_in(&root.join("cargo"), STAND_IN);
    }

    fn run(root: &Path) -> Run<'_> {
        Run {
            root,
            output: root,
            cargo: root.join("cargo").to_str().unwrap().to_owned(),
            tool: root.join("cargo").to_str().unwrap().to_owned(),
            base: "main".to_owned(),
            files: Vec::new(),
            flags: Vec::new(),
        }
    }

    fn directory(name: &str) -> std::path::PathBuf {
        Path::new(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("repository-mutants-{name}-{}", std::process::id()))
    }

    #[test]
    fn a_branch_is_read_from_where_it_left_main_to_the_working_tree() {
        let root = directory("branch");
        let _remove = crate::Scratch::new(&root);
        repository(&root);
        assert_eq!(
            run(&root).branch_changes(),
            BTreeMap::from([
                (
                    "src/a.rs".to_owned(),
                    vec![Change::Lines(2, 2), Change::Lines(10, 10)]
                ),
                ("src/ß.rs".to_owned(), vec![Change::Lines(1, usize::MAX)]),
            ])
        );
    }

    #[test]
    fn cargo_mutants_is_given_the_changed_functions_and_every_test() {
        let root = directory("command");
        let _remove = crate::Scratch::new(&root);
        repository(&root);
        let mut run = run(&root);
        let arguments = |run: &Run| -> Vec<String> {
            let command = run.command().unwrap().expect("a run");
            assert_eq!(command.get_current_dir(), Some(root.as_path()));
            let set: BTreeMap<_, _> = command.get_envs().collect();
            for (name, value) in [
                ("CARGO_BUILD_BUILD_DIR", Path::new("target")),
                ("CARGO_TARGET_DIR", Path::new("target")),
                ("CARGO", &root.join("scripts/mutants-cargo.sh")),
                ("MUTANTS_CARGO", &root.join("cargo")),
                ("MUTANTS_TARGETS", Path::new("--lib --bins --test=spec")),
                ("MUTANTS_SLOW", &run.slow_tests()),
                ("MUTANTS_KEY", Path::new(&run.key())),
                ("MUTANTS_SLOW_SECONDS", Path::new(SLOW_SECONDS)),
            ] {
                assert_eq!(set[OsStr::new(name)], Some(value.as_os_str()), "{name}");
            }
            command
                .get_args()
                .map(|argument| argument.to_str().unwrap().to_owned())
                .collect()
        };
        let at = root.display();
        let expected = |chosen: &str, flags: &[&str]| -> Vec<String> {
            let output = format!("--output={at}");
            let mut all = vec![
                "mutants",
                "--workspace",
                "--exclude=**/tests.rs",
                "--exclude=**/tests/**",
                chosen,
                &output,
                "--gitignore=true",
                "--cargo-arg=--locked",
                "--cargo-arg=--workspace",
                "--cargo-test-arg=--lib",
                "--cargo-test-arg=--bins",
                "--cargo-test-arg=--test=spec",
            ];
            all.extend(flags);
            all.into_iter().map(str::to_owned).collect()
        };
        let diff = format!("--in-diff={at}/functions.diff");
        assert_eq!(arguments(&run), expected(&diff, &[]));
        assert_eq!(
            std::fs::read_to_string(root.join("functions.diff")).unwrap(),
            "--- a/src/a.rs\t\n+++ b/src/a.rs\t\n@@ -0,0 +1,3 @@\n+fn first() {\n+    10;\n+}\n\
             @@ -5,0 +9,3 @@\n+fn last() {\n+    30;\n+}\n"
        );
        run.files = vec!["src/a.rs".to_owned()];
        run.flags = vec!["--jobs".to_owned(), "2".to_owned()];
        assert_eq!(
            arguments(&run),
            expected("--file=src/a.rs", &["--jobs", "2"])
        );
        let timed = |run: &Run| {
            let command = run.command().unwrap().expect("a run");
            let mut set = command.get_envs();
            let (_, value) = set.find(|(name, _)| *name == "MUTANTS_TARGETS").unwrap();
            value.unwrap().to_owned()
        };
        assert_ne!(timed(&run), "");
        run.flags = vec!["--baseline=skip".to_owned()];
        assert_eq!(timed(&run), "");
        run.flags.clear();
        std::fs::create_dir(root.join(".cargo")).unwrap();
        std::fs::write(root.join(".cargo/mutants.toml"), "").unwrap();
        assert_eq!(timed(&run), "");
    }

    #[test]
    fn a_run_with_nothing_to_try_is_not_made() {
        let root = directory("nothing");
        let _remove = crate::Scratch::new(&root);
        repository(&root);
        let mut run = run(&root);
        let problem = |run: &Run| run.command().expect_err("a problem");
        // The tool prints nothing in one case and an empty list in another, and
        // only for the changed functions or the named file: it has mutants
        // elsewhere that the flags keep.
        for files in [&[][..], &["src/a.rs".to_owned()]] {
            run.files = files.to_vec();
            for flag in ["--none", "--empty"] {
                run.flags = vec![flag.to_owned()];
                assert!(
                    problem(&run).contains("leaves no mutant"),
                    "{files:?} {flag}"
                );
            }
        }
        run.files = vec!["src/a.rs".to_owned(), "src/ß.rs".to_owned()];
        assert_eq!(
            problem(&run),
            "cargo-mutants has no mutant of src/ß.rs, read as a path from the root"
        );
        run.flags = vec!["--iterate".to_owned()];
        assert!(problem(&run).contains("goes on by itself"));
        run.files.clear();
        run.flags.clear();
        // A tool that reads the diff otherwise than this does, and keeps as
        // many mutants.
        let others = json(&[("first", 1, 3), ("other", 5, 7)]);
        std::fs::write(root.join("kept.json"), others).unwrap();
        assert!(problem(&run).starts_with("cargo-mutants would try"));
        // A branch whose functions are all as they were.
        std::fs::write(root.join("listed.json"), json(&[("other", 5, 7)])).unwrap();
        assert!(run.command().unwrap().is_none());
        // Code with no function that has a mutant, for which git is not asked.
        std::fs::write(root.join("listed.json"), "[]").unwrap();
        run.base = "nosuch".to_owned();
        assert!(run.command().unwrap().is_none());
    }

    /// The run itself in a process of its own, on this checkout, with a Cargo
    /// that answers from the environment.
    #[test]
    fn the_run_ends_as_cargo_mutants_does() {
        let root = directory("run");
        let _remove = crate::Scratch::new(&root);
        std::fs::create_dir_all(&root).unwrap();
        let cargo = root.join("cargo-mutants");
        crate::stand_in(
            &cargo,
            "#!/bin/sh\ncase \"$*\" in\n\
             metadata*) echo '{\"packages\": []}' ;;\n\
             *--version | -vV) echo 1 ;;\n\
             *--list*) echo \"$LISTED\" ;;\n\
             *) echo \"$MUTANTS_KEY\" >\"$MUTANTS_SLOW\"; exit \"$STATUS\" ;;\nesac\n",
        );
        let listed = json(&[("first", 1, 3)]);
        let path = std::env::var_os("PATH").unwrap();
        let path =
            std::env::join_paths(std::iter::once(root.clone()).chain(std::env::split_paths(&path)))
                .unwrap();
        let in_git = asked(&root, |_| None).files_digest().is_some();
        for (file, listed, status, passes, says) in [
            ("src/a.rs", listed.as_str(), "2", true, "lists and logs: "),
            ("src/a.rs", &listed, "4", false, "with nothing changed"),
            ("src/b.rs", &listed, "0", false, "no mutant of src/b.rs"),
            // Stopped, and then gone on with.
            ("src/a.rs", &listed, "1", false, "could not make the run"),
            ("src/a.rs", &listed, "1", false, "going on with the run"),
            (
                "",
                "[]",
                "1",
                true,
                "no function that has a mutant differs from HEAD",
            ),
        ] {
            // A source archive has no git to say that nothing changed.
            if says.starts_with("going on") && !in_git {
                continue;
            }
            let output = Command::new(std::env::current_exe().unwrap())
                .args([RUN, "--ignored", "--exact", "--nocapture"])
                .env("CARGO", &cargo)
                .env("PATH", &path)
                .env("MUTANTS_OUTPUT", &root)
                .env("LISTED", listed)
                .env("STATUS", status)
                .env("MUTANTS_BASE", "HEAD")
                .env("MUTANTS_FILE", file)
                .env_remove("MUTANTS_FLAGS")
                .output()
                .expect("the test binary runs");
            let printed = [output.stdout, output.stderr].concat();
            let printed = String::from_utf8_lossy(&printed);
            assert_eq!(output.status.success(), passes, "{says}: {printed}");
            assert!(printed.contains(says), "{says}: {printed}");
            let goes_on = printed.contains("going on with");
            assert_eq!(goes_on, says.starts_with("going on"), "{says}: {printed}");
        }
    }

    /// Whether the run leaves out what was caught, when one that was stopped
    /// left this key behind.
    fn goes_on(run: &Run, stopped: &str) -> bool {
        std::fs::write(run.slow_tests(), format!("{stopped}\nslow\n")).unwrap();
        let command = run.command().unwrap().expect("a run");
        let iterates = command.get_args().any(|argument| argument == "--iterate");
        // Another run may be using it.
        let left = std::fs::read_to_string(run.slow_tests()).unwrap();
        assert_eq!(left, format!("{stopped}\nslow\n"));
        iterates
    }

    /// Each change is undone before the next, so that each counts alone.
    #[test]
    fn a_stopped_run_goes_on_only_where_nothing_has_changed() {
        let root = directory("goes-on");
        let _remove = crate::Scratch::new(&root);
        let output = directory("goes-on-output");
        let _remove_output = crate::Scratch::new(&output);
        repository(&root);
        let run = || Run {
            output: &output,
            ..run(&root)
        };
        let key = run().key();
        assert!(goes_on(&run(), &key));
        let at = |file: &str| root.join(file);
        // A file of the branch, one that is no code, an untracked one, and the
        // version of the two tools, which the stand-ins share.
        for file in ["src/a.rs", "src/a.txt", "src/ß.rs"] {
            let before = std::fs::read(at(file)).unwrap();
            std::fs::write(at(file), [&before[..], b"\n"].concat()).unwrap();
            assert!(!goes_on(&run(), &key), "{file}");
            std::fs::write(at(file), before).unwrap();
            assert!(goes_on(&run(), &key), "{file} as it was");
        }
        // A new file, a link in the place of a file with its content, a file
        // that is gone, and another mode.
        std::fs::write(at("new.txt"), "").unwrap();
        assert!(!goes_on(&run(), &key), "a new file");
        std::fs::remove_file(at("new.txt")).unwrap();
        std::fs::rename(at("src/a.txt"), at("src/ignored.rs")).unwrap();
        assert!(!goes_on(&run(), &key), "a file that is gone");
        std::os::unix::fs::symlink("ignored.rs", at("src/a.txt")).unwrap();
        let linked = run().key();
        assert!(!goes_on(&run(), &key), "a link");
        std::fs::remove_file(at("src/a.txt")).unwrap();
        std::os::unix::fs::symlink("a.rs", at("src/a.txt")).unwrap();
        assert!(!goes_on(&run(), &linked), "another link");
        std::fs::remove_file(at("src/a.txt")).unwrap();
        std::fs::rename(at("src/ignored.rs"), at("src/a.txt")).unwrap();
        let read_only = || {
            let mut permissions = std::fs::metadata(at("src/a.txt")).unwrap().permissions();
            permissions.set_readonly(true);
            std::fs::set_permissions(at("src/a.txt"), permissions).unwrap();
        };
        let before = std::fs::metadata(at("src/a.txt")).unwrap().permissions();
        read_only();
        assert!(!goes_on(&run(), &key), "another mode");
        std::fs::set_permissions(at("src/a.txt"), before).unwrap();
        // git names a repository inside this one, and none of its files.
        git(&root, &["init", "-q", "inner"]);
        assert!(!goes_on(&run(), &key), "a repository inside");
        std::fs::remove_dir_all(at("inner")).unwrap();
        // What git ignores is in no copy.
        std::fs::write(at("src/ignored.rs"), "fn other() {}\n").unwrap();
        assert!(goes_on(&run(), &key), "an ignored file");
        // The variables.
        let changed = |change: &dyn Fn(&mut Run)| {
            let mut other = run();
            change(&mut other);
            assert!(goes_on(&other, &other.key()));
            goes_on(&other, &key)
        };
        assert!(!changed(&|run| run.base = "main~0".to_owned()), "base");
        assert!(
            !changed(&|run| run.files = vec!["src/a.rs".to_owned()]),
            "files"
        );
        assert!(
            !changed(&|run| run.flags = vec!["--caught".to_owned()]),
            "flags"
        );
        // The two tools, each by a stand-in with a version of its own.
        let other = root.join(".git/other");
        crate::stand_in(&other, &STAND_IN.replace("cat version", "echo 2"));
        let other = other.to_str().unwrap();
        assert!(
            !changed(&|run| run.tool = other.to_owned()),
            "cargo-mutants"
        );
        assert!(!changed(&|run| run.cargo = other.to_owned()), "cargo");
        assert!(goes_on(&run(), &key), "all as it was");
    }

    /// cargo-mutants cuts the shards after it leaves out what was caught. And
    /// with no repository there is no telling what changed.
    #[test]
    fn a_shard_and_a_tree_outside_git_start_afresh() {
        let root = directory("afresh");
        let _remove = crate::Scratch::new(&root);
        // Outside the tree, which the file it takes would change.
        let output = directory("afresh-output");
        let _remove_output = crate::Scratch::new(&output);
        repository(&root);
        let run = || Run {
            output: &output,
            ..run(&root)
        };
        for flags in [&["--shard", "0/2"][..], &["--shard=0/2"]] {
            let mut run = run();
            run.flags = flags.iter().map(|&flag| flag.to_owned()).collect();
            assert!(!goes_on(&run, &run.key()), "{flags:?}");
        }
        std::fs::remove_dir_all(root.join(".git")).unwrap();
        // A file where git looks for its directory ends its search upwards,
        // which would find this checkout.
        std::fs::write(root.join(".git"), "gitdir: nosuch\n").unwrap();
        let mut run = run();
        run.files = vec!["src/a.rs".to_owned()];
        assert!(!goes_on(&run, &run.key()));
    }

    /// One that was stopped leaves the file, and one made to its end takes it.
    #[test]
    fn a_run_made_to_its_end_is_not_gone_on_with() {
        let root = directory("end");
        let _remove = crate::Scratch::new(&root);
        let output = directory("end-output");
        let _remove_output = crate::Scratch::new(&output);
        repository(&root);
        for (status, left) in [(0, false), (2, false), (3, false), (4, false), (1, true)] {
            let tool = root.join(format!(".git/tool-{status}"));
            let text = STAND_IN.replace(
                "metadata*)",
                &format!("*--output=*) exit {status} ;;\nmetadata*)"),
            );
            crate::stand_in(&tool, &text);
            let mut run = run(&root);
            run.output = &output;
            run.tool = tool.to_str().unwrap().to_owned();
            std::fs::write(run.slow_tests(), run.key()).unwrap();
            assert_eq!(run.make().is_err(), matches!(status, 1 | 4), "{status}");
            assert_eq!(run.slow_tests().exists(), left, "{status}");
        }
    }

    /// `scripts/mutants-cargo.sh`, with a Cargo that logs its arguments and
    /// ends with status 101 at the half or the timing that `FAILS` names.
    struct Wrapped<'a> {
        root: &'a Path,
        targets: &'a str,
    }

    const LOGS: &str = "#!/bin/sh\n\
        [ \"$CARGO\" = \"$0\" ] || exit 7\n\
        echo \"$*\" >>\"$LOG\"\n\
        case \"$*\" in\n\
        *--report-time*) half=timing; cat \"$TIMES\" ;;\n\
        *--no-run*) half=build ;;\n\
        *--skip*) half=quick ;;\n\
        *) half=slow ;;\nesac\n\
        [ \"$half\" != \"$FAILS\" ] || exit 101\n";

    impl<'a> Wrapped<'a> {
        fn new(root: &'a Path) -> Self {
            crate::stand_in(&root.join("cargo"), LOGS);
            Self {
                root,
                targets: "--lib --bins",
            }
        }

        /// The status, and the calls of Cargo.
        fn call(&self, arguments: &[&str], fails: &str) -> (i32, Vec<String>) {
            let log = self.root.join("log");
            std::fs::write(&log, "").unwrap();
            let output = Command::new(
                Path::new(env!("CARGO_MANIFEST_DIR")).join("scripts/mutants-cargo.sh"),
            )
            .args(arguments)
            .env("CARGO", "the wrapper")
            .env("MUTANTS_CARGO", self.root.join("cargo"))
            .env("MUTANTS_SLOW", self.slow())
            .env("MUTANTS_KEY", "key")
            .env("MUTANTS_SLOW_SECONDS", SLOW_SECONDS)
            .env("MUTANTS_TARGETS", self.targets)
            .env("LOG", &log)
            .env("TIMES", self.root.join("times"))
            .env("FAILS", fails)
            .output()
            .expect("the script runs");
            let calls = std::fs::read_to_string(&log).unwrap();
            (
                output.status.code().unwrap(),
                calls.lines().map(str::to_owned).collect(),
            )
        }

        fn slow(&self) -> PathBuf {
            self.root.join("slow-tests.txt")
        }
    }

    const RUNNER: &str = "--config target.\"cfg(all())\".runner = [\"env\", \"RUSTC_BOOTSTRAP=1\"]";

    /// The build of a mutant has no limit, so none is timed: a test that fails
    /// at the timing, or a build that does, ends the run at the unchanged copy.
    #[test]
    fn the_first_build_is_followed_by_the_timing_of_every_test() {
        let root = directory("timing");
        let _remove = crate::Scratch::new(&root);
        let wrapped = Wrapped::new(&root);
        std::fs::write(
            root.join("times"),
            "test a::quick ... ok <0.499s>\ntest a::slow ... ok <0.500s>\n\
             test b - should panic ... ok <12.000s>\ntest c ... ignored\n\
             test a::slow ... ok <3.000s>\n\
             test result: ok. 5 passed; finished in 9.00s\n",
        )
        .unwrap();
        let build = ["test", "--no-run", "--locked"];
        let built = build.join(" ");
        let timing =
            format!("{RUNNER} test --locked --lib --bins -- -Z unstable-options --report-time");
        // Nothing yet, and what another run left.
        for left in [None, Some("other key\nold\n")] {
            let _ = std::fs::remove_file(wrapped.slow());
            if let Some(left) = left {
                std::fs::write(wrapped.slow(), left).unwrap();
            }
            let calls = wrapped.call(&build, "build");
            assert_eq!(calls, (101, vec![built.clone()]));
            // A mutant that does not build may be on this run's lists now.
            assert!(!wrapped.slow().exists(), "{left:?}");
            if let Some(left) = left {
                std::fs::write(wrapped.slow(), left).unwrap();
            }
            let calls = wrapped.call(&build, "timing");
            assert_eq!(calls, (101, vec![built.clone(), timing.clone()]));
            assert!(!wrapped.slow().exists(), "{left:?}");
            let calls = wrapped.call(&build, "");
            assert_eq!(calls, (0, vec![built.clone(), timing.clone()]));
            let list = std::fs::read_to_string(wrapped.slow()).unwrap();
            assert_eq!(list, "key\na::slow\nb\n");
            // The build of a mutant.
            for (fails, status) in [("", 0), ("build", 101)] {
                assert_eq!(wrapped.call(&build, fails), (status, vec![built.clone()]));
            }
        }
        let mut names: Vec<_> = std::fs::read_dir(&root)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        names.sort();
        assert_eq!(names, ["cargo", "log", "slow-tests.txt", "times"]);
    }

    /// So a mutant is missed only when both halves pass, and the one limit of
    /// cargo-mutants, which it takes from this call on the unchanged copy, is
    /// on both together. A test of either half that fails there fails the
    /// call, and with it the run, before a mutant.
    #[test]
    fn a_mutant_meets_the_quick_tests_and_then_the_slow_ones() {
        let root = directory("halves");
        let _remove = crate::Scratch::new(&root);
        let wrapped = Wrapped::new(&root);
        std::fs::write(wrapped.slow(), "key\na::slow\nb\n").unwrap();
        let quick = "test --lib -- --skip a::slow --skip b".to_owned();
        let slow = "test --lib -- a::slow b".to_owned();
        for (fails, status, calls) in [
            ("", 0, vec![quick.clone(), slow.clone()]),
            ("slow", 101, vec![quick.clone(), slow]),
            ("quick", 101, vec![quick]),
        ] {
            assert_eq!(wrapped.call(&["test", "--lib"], fails), (status, calls));
        }
        // No slow test: no second half, which would be every test again.
        std::fs::write(wrapped.slow(), "key\n").unwrap();
        let (status, calls) = wrapped.call(&["test", "--lib"], "");
        assert_eq!((status, calls), (0, vec!["test --lib".to_owned()]));
    }

    /// cargo-mutants puts such a mutant on no list, and a failed one on one.
    #[test]
    fn a_cargo_that_a_signal_ends_ends_the_script_by_it() {
        let root = directory("signal");
        let _remove = crate::Scratch::new(&root);
        crate::stand_in(&root.join("cargo"), "#!/bin/sh\nkill -KILL $$\n");
        let list = root.join("slow-tests.txt");
        std::fs::write(&list, "key\nslow\n").unwrap();
        for arguments in [&["test", "--no-run"][..], &["test", "--lib"]] {
            let status = Command::new(
                Path::new(env!("CARGO_MANIFEST_DIR")).join("scripts/mutants-cargo.sh"),
            )
            .args(arguments)
            .env("MUTANTS_TARGETS", "--lib")
            .env("MUTANTS_CARGO", root.join("cargo"))
            .env("MUTANTS_SLOW", &list)
            .env("MUTANTS_KEY", "key")
            .env("MUTANTS_SLOW_SECONDS", SLOW_SECONDS)
            .status()
            .expect("the script runs");
            assert_eq!(status.signal(), Some(9), "{arguments:?}");
        }
    }

    /// With no targets to time. The key is written all the same, for the lists
    /// are this run's now; but not by what cargo-mutants asks before they are.
    #[test]
    fn tests_that_are_not_divided_are_handed_on() {
        let root = directory("other");
        let _remove = crate::Scratch::new(&root);
        let wrapped = Wrapped {
            targets: "",
            ..Wrapped::new(&root)
        };
        for (arguments, writes) in [
            (&["metadata", "--no-deps"][..], false),
            (&["locate-project"], false),
            (&["test", "--no-run", "--lib"], true),
            (&["test", "--lib", "filter"], true),
            (&["nextest", "run", "--no-run"], true),
            (&["check", "--tests"], true),
        ] {
            let left = "other key\nold\n";
            std::fs::write(wrapped.slow(), left).unwrap();
            for _ in 0..2 {
                let expected = (0, vec![arguments.join(" ")]);
                assert_eq!(wrapped.call(arguments, ""), expected);
                let list = std::fs::read_to_string(wrapped.slow()).unwrap();
                assert_eq!(list, if writes { "key\n" } else { left }, "{arguments:?}");
            }
        }
    }

    /// The real harness, this test program: it times each test as the script
    /// reads it, and its two halves are every test.
    #[test]
    fn the_harness_takes_what_the_script_gives_it() {
        let root = directory("harness");
        let _remove = crate::Scratch::new(&root);
        let program = std::env::current_exe().unwrap();
        // What Cargo hands the program is behind `--`. Two quick tests stand
        // for all of them where they are run.
        crate::stand_in(
            &root.join("cargo"),
            "#!/bin/sh\n\
             case \"$*\" in *--no-run*) exit ;; esac\n\
             while [ \"$1\" != -- ]; do shift; done\nshift\n\
             case \"$*\" in *--report-time*) set -- $ONLY \"$@\"; export RUSTC_BOOTSTRAP=1 ;;\n\
             *) set -- --list \"$@\" ;; esac\n\
             exec \"$PROGRAM\" \"$@\"\n",
        );
        let only = [
            "mutants::a_diff_is_read_hunk_by_hunk",
            "mutants::only_a_run_that_was_made_passes",
        ];
        let call = |arguments: &[&str]| -> Vec<String> {
            let output = Command::new(
                Path::new(env!("CARGO_MANIFEST_DIR")).join("scripts/mutants-cargo.sh"),
            )
            .args(arguments)
            .env("MUTANTS_TARGETS", "--lib")
            .env("MUTANTS_CARGO", root.join("cargo"))
            .env("MUTANTS_SLOW", root.join("slow"))
            .env("MUTANTS_KEY", "key")
            .env("MUTANTS_SLOW_SECONDS", "0")
            .env("PROGRAM", &program)
            .env("ONLY", only.join(" "))
            .output()
            .expect("the script runs");
            let printed = String::from_utf8(output.stdout).unwrap();
            assert!(output.status.success(), "{printed}");
            let mut listed: Vec<String> = printed
                .lines()
                .filter_map(|line| line.strip_suffix(": test").map(str::to_owned))
                .collect();
            listed.sort();
            listed
        };
        call(&["test", "--no-run"]);
        assert_eq!(
            std::fs::read_to_string(root.join("slow")).unwrap(),
            format!("key\n{}\n{}\n", only[0], only[1])
        );
        let halves = call(&["test"]);
        let output = Command::new(&program).arg("--list").output().unwrap();
        let mut every: Vec<String> = String::from_utf8(output.stdout)
            .unwrap()
            .lines()
            .filter_map(|line| line.strip_suffix(": test").map(str::to_owned))
            .collect();
        every.sort();
        assert!(every.len() > 2);
        assert_eq!(halves, every);
    }

    /// Not a branch that changes nothing.
    #[test]
    #[should_panic(expected = "nosuch")]
    fn a_base_git_does_not_know_stops_the_run() {
        let root = directory("base");
        let _remove = crate::Scratch::new(&root);
        repository(&root);
        let mut run = run(&root);
        run.base = "nosuch".to_owned();
        let _ = run.command();
    }
}

#[test]
fn a_diff_is_read_hunk_by_hunk() {
    let diff = "\
diff --git a/src/a.rs b/src/a.rs
index 1111111..2222222 100644
--- a/src/a.rs
+++ b/src/a.rs
@@ -1,2 +1,3 @@ fn a() {
--- a/src/c.rs
-@@ -1 +1 @@
+first
+@@ -7 +7 @@
+++ b/src/c.rs
\\ No newline at end of file
@@ -9 +10,0 @@ fn b() {
-gone
diff --git a/src/old.rs b/src/new one.rs
similarity index 90%
rename from src/old.rs
rename to src/new one.rs
--- a/src/old.rs
+++ b/src/new one.rs\t
@@ -1,0 +2 @@
+++ b/src/c.rs
@@ -4 +5 @@
-a
\\ No newline at end of file
+b
\\ No newline at end of file
diff --git a/src/gone.rs b/src/gone.rs
deleted file mode 100644
--- a/src/gone.rs
+++ /dev/null
@@ -1 +0,0 @@
-a
";
    assert_eq!(
        changes(diff),
        BTreeMap::from([
            ("/dev/null".to_owned(), vec![Change::RemovedAfter(0)]),
            (
                "src/a.rs".to_owned(),
                vec![Change::Lines(1, 3), Change::RemovedAfter(10)]
            ),
            (
                "src/new one.rs".to_owned(),
                vec![Change::Lines(2, 2), Change::Lines(5, 5)]
            ),
        ])
    );
}

#[test]
fn each_variable_of_make_mutants_is_read() {
    let output = Path::new("");
    let run = asked(output, |name| match name {
        "MUTANTS_BASE" => Some("release".to_owned()),
        "MUTANTS_FILE" => Some("src/a.rs src/b.rs".to_owned()),
        "MUTANTS_FLAGS" => Some(" --shard 0/4 ".to_owned()),
        _ => None,
    });
    assert_eq!(run.base, "release");
    assert_eq!(run.files, ["src/a.rs", "src/b.rs"]);
    assert_eq!(run.flags, ["--shard", "0/4"]);
    let run = asked(output, |_| None);
    assert_eq!(run.base, "origin/main");
    assert!(run.files.is_empty() && run.flags.is_empty());
}

#[test]
fn git_reads_the_repository_at_the_root() {
    let run = asked(Path::new(""), |_| None);
    let command = run.program("git", &["status"]);
    assert_eq!(command.get_current_dir(), Some(run.root));
    let removed: Vec<_> = command.get_envs().collect();
    for variable in [
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_INDEX_FILE",
        "GIT_DIFF_OPTS",
        "GIT_LITERAL_PATHSPECS",
        "GIT_GLOB_PATHSPECS",
        "GIT_NOGLOB_PATHSPECS",
        "GIT_ICASE_PATHSPECS",
    ] {
        assert!(removed.contains(&(variable.as_ref(), None)), "{variable}");
    }
}

/// Each target that tests product code runs, a new one with no list to edit.
#[test]
fn the_tests_of_both_packages_run_on_a_mutant() {
    let run = asked(Path::new(""), |_| None);
    let targets = test_targets(&run.metadata());
    assert_eq!(targets[..2], ["--lib", "--bins"]);
    let mut expected: Vec<String> = ["tests", "engine/tests"]
        .iter()
        .flat_map(|directory| std::fs::read_dir(run.root.join(directory)).unwrap())
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.extension().is_some_and(|extension| extension == "rs"))
        .map(|path| path.file_stem().unwrap().to_str().unwrap().to_owned())
        .filter(|name| !["manifest", "repository"].contains(&name.as_str()))
        .filter(|name| !name.starts_with('.'))
        .map(|name| format!("--test={name}"))
        .collect();
    let mut tests = targets[2..].to_vec();
    expected.sort();
    tests.sort();
    assert_eq!(tests, expected);
    assert!(tests.contains(&"--test=spec".to_owned()));
}

#[test]
fn a_flag_that_changes_what_cargo_is_asked_leaves_the_tests_whole() {
    let flags = |text: &str| -> Vec<String> { text.split(' ').map(str::to_owned).collect() };
    for text in [
        "-- filter",
        "--caught -- filter",
        "--cargo-test-arg=filter",
        "--cargo-test-arg filter",
        "--cargo-arg=filter",
        "-C filter",
        "-vC filter",
        "--config other.toml",
        "--baseline=skip",
        "--build-timeout-multiplier=2",
        "--check",
        "--test-tool=nextest",
    ] {
        assert!(!divided(&flags(text)), "{text}");
    }
    assert!(divided(&[]));
    // A `C` of a pattern.
    assert!(divided(&flags("--re Crl")));
    assert!(divided(&flags("--re=Crl")));
    assert!(divided(&flags(
        "--caught --unviable --re -> --shard 0/4 -j 2"
    )));
}

/// A list of survivors is an answer; a run that stopped is none.
#[test]
fn only_a_run_that_was_made_passes() {
    for made in [0, 2, 3] {
        assert_eq!(finished(Some(made)), Ok(()));
    }
    for stopped in [Some(1), Some(4), Some(5), Some(6), Some(70), None] {
        assert!(finished(stopped).is_err(), "{stopped:?}");
    }
    assert!(finished(Some(4)).unwrap_err().contains("nothing changed"));
    assert!(finished(Some(1)).unwrap_err().contains("could not make"));
}
