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
//! The run is an ignored test, so that nothing else needs cargo-mutants.

use serde::Deserialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
    process::Command,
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
            .env_remove("GIT_ICASE_PATHSPECS");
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
        let list = self.printed(&self.cargo, &arguments);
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

    /// The call of cargo-mutants, none when the branch changes no function, or
    /// why there is nothing to run.
    fn command(&self) -> Result<Option<Command>, String> {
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
        let mut command = Command::new(&self.cargo);
        command
            .arg("mutants")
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
                test_targets(&self.metadata())
                    .iter()
                    .map(|target| format!("--cargo-test-arg={target}")),
            )
            .args(&self.flags)
            .current_dir(self.root)
            // Under each copy, both what Cargo builds and what it keeps while
            // building: one directory for the copies of two jobs, which the
            // caller's environment or Cargo's configuration can name, would
            // mix their builds.
            .env("CARGO_TARGET_DIR", "target")
            .env("CARGO_BUILD_BUILD_DIR", "target");
        Ok(Some(command))
    }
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
    let output = Path::new(env!("CARGO_TARGET_TMPDIR")).join("mutants");
    std::fs::create_dir_all(&output).unwrap();
    let run = asked(&output, |name| std::env::var(name).ok());
    let Some(mut command) = run.command().unwrap_or_else(|problem| panic!("{problem}")) else {
        println!("no function that has a mutant differs from {}", run.base);
        return;
    };
    let status = command.status().expect("cargo runs");
    println!("lists and logs: {}", output.join("mutants.out").display());
    if let Err(problem) = finished(status.code()) {
        panic!("{problem} ({status})");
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

    /// `first` on lines 1 to 3, `other` on 5 to 7 and `last` on 9 to 11.
    const SOURCE: &str = "fn first() {\n    1;\n}\n\nfn other() {\n    2;\n}\n\n\
                          fn last() {\n    3;\n}\n";
    const STAND_IN: &str = "#!/bin/sh\ncase \"$*\" in\n\
        metadata*) cat metadata.json ;;\n\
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
        crate::stand_in(&root.join("cargo"), STAND_IN);
    }

    fn run(root: &Path) -> Run<'_> {
        Run {
            root,
            output: root,
            cargo: root.join("cargo").to_str().unwrap().to_owned(),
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
            let set: Vec<_> = command.get_envs().collect();
            assert_eq!(
                set,
                ["CARGO_BUILD_BUILD_DIR", "CARGO_TARGET_DIR"]
                    .map(|name| (name.as_ref(), Some("target".as_ref())))
            );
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
        run.flags = vec!["--shard".to_owned(), "0/2".to_owned()];
        assert_eq!(
            arguments(&run),
            expected("--file=src/a.rs", &["--shard", "0/2"])
        );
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
        let cargo = root.join("cargo");
        crate::stand_in(
            &cargo,
            "#!/bin/sh\ncase \"$*\" in\n\
             metadata*) echo '{\"packages\": []}' ;;\n\
             *--list*) echo \"$LISTED\" ;;\n\
             *) exit \"$STATUS\" ;;\nesac\n",
        );
        let listed = json(&[("first", 1, 3)]);
        for (file, listed, status, passes, says) in [
            ("src/a.rs", listed.as_str(), "2", true, "lists and logs: "),
            ("src/a.rs", &listed, "4", false, "with nothing changed"),
            ("src/b.rs", &listed, "0", false, "no mutant of src/b.rs"),
            (
                "",
                "[]",
                "1",
                true,
                "no function that has a mutant differs from HEAD",
            ),
        ] {
            let output = Command::new(std::env::current_exe().unwrap())
                .args([RUN, "--ignored", "--exact", "--nocapture"])
                .env("CARGO", &cargo)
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
        }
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
