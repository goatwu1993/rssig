//! BUILD-T033: `scripts/pr-check.sh` (`make pr-check`) fails a branch for
//! each thing it checks, and passes one that breaks none. Each test builds a
//! repository of its own, with a bare `origin`, and stands a script in for
//! `gh`.

use std::path::Path;

use crate::tasks::{read, root};

/// `make pr-check` runs the script.
#[cfg(unix)]
#[test]
fn the_target_runs_the_script() {
    let output = std::process::Command::new("make")
        .args(["-n", "--no-print-directory", "pr-check"])
        .current_dir(root())
        .env_remove("MAKEFLAGS")
        .env_remove("MAKELEVEL")
        .env_remove("MFLAGS")
        .env_remove("GNUMAKEFLAGS")
        .env("MAKEFILES", "/dev/null")
        .output()
        .expect("make runs");
    assert_eq!(
        String::from_utf8_lossy(&output.stdout).trim(),
        "scripts/pr-check.sh"
    );
}

/// The report's script names the inputs in the form `pr-check.sh` reads.
#[test]
fn the_verdict_report_names_its_head_and_inputs() {
    let script = read("scripts/verdict-report.sh");
    assert!(script.contains(r#"scripts/verdict-inputs.sh" "$root")""#));
    assert!(script.contains("echo \"head: "), "no head line");
    assert!(script.contains(", inputs $inputs\""), "no inputs digest");
}

#[cfg(unix)]
mod on_a_branch {
    use std::{
        os::unix::fs::PermissionsExt,
        path::PathBuf,
        process::{Command, Output},
    };

    use super::{Path, root};

    const SUBJECT: &str = "fix(crl): CRL-T001 read the list once";

    /// A branch of one commit on a repository of its own.
    struct Branch {
        top: PathBuf,
        work: PathBuf,
    }

    impl Drop for Branch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.top);
        }
    }

    /// Git with no configuration of the developer's: no signing, no hooks.
    fn isolate(command: &mut Command) -> &mut Command {
        command
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_AUTHOR_NAME", "a")
            .env("GIT_AUTHOR_EMAIL", "a@example.invalid")
            .env("GIT_COMMITTER_NAME", "a")
            .env("GIT_COMMITTER_EMAIL", "a@example.invalid")
            .env_remove("GIT_DIR")
            .env_remove("GIT_WORK_TREE")
            .env_remove("GIT_INDEX_FILE")
    }

    fn write(path: &Path, text: &str) {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }

    impl Branch {
        fn new(name: &str) -> Self {
            let top = Path::new(env!("CARGO_TARGET_TMPDIR"))
                .join(format!("repository-pr-check-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&top);
            let work = top.join("work");
            std::fs::create_dir_all(&work).unwrap();
            let branch = Branch { top, work };
            branch.git_in(
                &branch.top,
                &["init", "-q", "--bare", "an-owner/a-name.git"],
            );
            branch.git(&["init", "-q"]);
            branch.git(&["checkout", "-q", "-b", "main"]);
            branch.git(&["remote", "add", "origin", "../an-owner/a-name.git"]);
            branch.file(
                "scopes.yml",
                "# a comment\nscopes:\n  crl:\n    kind: decision\n  p7s:\n    kind: format\n",
            );
            branch.file("engine/src/lib.rs", "fn a_test_in_the_tree() {}\n");
            branch.file("notes.md", "`a_name_only_documents_write`\n");
            branch.git(&["add", "-A"]);
            branch.git(&["commit", "-q", "-m", "base"]);
            branch.git(&["push", "-q", "origin", "main"]);
            branch.git(&["checkout", "-q", "-b", "a-task"]);
            branch.file("engine/src/lib.rs", "fn a_test_in_the_tree() { }\n");
            branch.git(&["add", "-A"]);
            branch.commit_message(&format!("{SUBJECT}\n\nOne read, not two.\n"));
            branch
        }

        fn git_in(&self, directory: &Path, arguments: &[&str]) -> String {
            let output = isolate(Command::new("git").args(arguments).current_dir(directory))
                .output()
                .expect("git runs");
            assert!(
                output.status.success(),
                "git {arguments:?}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            String::from_utf8(output.stdout).unwrap().trim().to_owned()
        }

        fn git(&self, arguments: &[&str]) -> String {
            self.git_in(&self.work, arguments)
        }

        fn file(&self, path: &str, text: &str) {
            write(&self.work.join(path), text);
        }

        /// Gives the branch's commit this message: the first commits the
        /// index, a later one amends it.
        fn commit_message(&self, message: &str) {
            let file = self.top.join("message.txt");
            write(&file, message);
            let ahead = self.git(&["rev-list", "--count", "origin/main..HEAD"]) != "0";
            let file = file.to_str().unwrap();
            let mut arguments = vec!["commit", "-q", "--cleanup=verbatim", "-F", file];
            if ahead {
                arguments.push("--amend");
            }
            self.git(&arguments);
        }

        /// The script, with `gh` standing in as the shell text given.
        fn check_with(&self, gh: &str, variables: &[(&str, &Path)]) -> (Option<i32>, String) {
            let path = self.top.join("gh");
            write(&path, gh);
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
            let mut command = Command::new("bash");
            command
                .arg(root().join("scripts/pr-check.sh"))
                .env("PR_CHECK_ROOT", &self.work)
                .env("PR_CHECK_GH", &path)
                .env_remove("PR_CHECK_DESCRIPTION")
                .envs(variables.iter().copied());
            let Output {
                status,
                stdout,
                stderr,
            } = isolate(&mut command).output().expect("bash runs");
            let printed = String::from_utf8_lossy(&stdout) + String::from_utf8_lossy(&stderr);
            (status.code(), printed.into_owned())
        }

        /// With no pull request open for the branch: the script's filter is
        /// run over an empty list, where `jq` is.
        fn check(&self) -> (Option<i32>, String) {
            self.check_with(
                "#!/bin/sh\n\
                 if command -v jq >/dev/null 2>&1; then echo '[]' | jq -r \"$4\"; fi\n",
                &[],
            )
        }

        /// With an open pull request of this title and description. What
        /// `gh` is asked is checked, and its filter is run where `jq` is.
        fn check_pull(&self, title: &str, body: &str) -> (Option<i32>, String) {
            self.check_pull_with(title, body, &[])
        }

        fn check_pull_with(
            &self,
            title: &str,
            body: &str,
            variables: &[(&str, &Path)],
        ) -> (Option<i32>, String) {
            let json = format!(
                r#"[{{"number": 7, "title": {}, "body": {}}}]"#,
                serde_json::to_string(title).unwrap(),
                serde_json::to_string(body).unwrap()
            );
            write(&self.top.join("pulls.json"), &json);
            write(
                &self.top.join("pulls.txt"),
                &format!("7\n{title}\n{body}\n"),
            );
            self.check_with(
                "#!/bin/sh\n\
                 case \"$2\" in\n\
                 'repos/an-owner/a-name/pulls?state=open&head=an-owner:a-task') ;;\n\
                 'repos/an-owner/a-name/pulls?state=open&head=an-owner:'*) exit 0 ;;\n\
                 *) exit 1 ;;\n\
                 esac\n\
                 here=\"$(dirname \"$0\")\"\n\
                 if command -v jq >/dev/null 2>&1; then jq -r \"$4\" \"$here/pulls.json\"\n\
                 else cat \"$here/pulls.txt\"; fi\n",
                variables,
            )
        }

        fn inputs(&self, commit: Option<&str>) -> String {
            let mut command = Command::new("bash");
            command
                .arg(root().join("scripts/verdict-inputs.sh"))
                .arg(&self.work)
                .args(commit);
            let output = isolate(&mut command).output().expect("bash runs");
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            String::from_utf8(output.stdout).unwrap().trim().to_owned()
        }
    }

    #[track_caller]
    fn passes((code, printed): (Option<i32>, String)) {
        assert_eq!(code, Some(0), "{printed}");
        assert!(!printed.contains("FAIL"), "{printed}");
    }

    /// Exactly one failure, and it says this.
    #[track_caller]
    fn fails((code, printed): (Option<i32>, String), says: &str) {
        assert_eq!(code, Some(1), "{printed}");
        let failures: Vec<&str> = printed
            .lines()
            .filter(|line| line.starts_with("FAIL: "))
            .collect();
        assert_eq!(failures.len(), 1, "{printed}");
        assert!(failures[0].contains(says), "{says}: {printed}");
    }

    #[test]
    fn a_branch_of_one_commit_on_main_passes() {
        let branch = Branch::new("good");
        let (code, printed) = branch.check();
        assert!(printed.contains("no open pull request"), "{printed}");
        passes((code, printed));
        passes(branch.check_pull(SUBJECT, "## Outcome\nOne read, not two.\n"));
    }

    #[test]
    fn a_second_commit_fails() {
        let branch = Branch::new("two-commits");
        branch.git(&["commit", "-q", "--allow-empty", "-m", SUBJECT]);
        fails(branch.check(), "2 commits");
    }

    #[test]
    fn a_branch_with_no_commit_of_its_own_fails() {
        let branch = Branch::new("no-commit");
        branch.git(&["push", "-q", "origin", "a-task:main"]);
        fails(branch.check(), "0 commits");
    }

    #[test]
    fn a_branch_main_has_moved_past_fails() {
        let branch = Branch::new("behind");
        branch.git(&["checkout", "-q", "main"]);
        branch.git(&["commit", "-q", "--allow-empty", "-m", "moved"]);
        branch.git(&["push", "-q", "origin", "main"]);
        // The script fetches: the local record of main is put back.
        branch.git(&["update-ref", "refs/remotes/origin/main", "HEAD~1"]);
        branch.git(&["checkout", "-q", "a-task"]);
        fails(branch.check(), "main has moved");
    }

    #[test]
    fn the_subject_has_the_form_of_a_title() {
        let branch = Branch::new("subject");
        for subject in [
            "docs: group TODO tasks by scope",
            "feat(p7s): P7S-T001 read a detached file",
            "refactor(crl): CRL-T001 read it once",
            "test(crl): CRL-T001 read it once",
            "build: name the targets",
        ] {
            branch.commit_message(&format!("{subject}\n"));
            passes(branch.check());
        }
        for subject in [
            "fix: CRL-T001 read it once",
            "fix(crl): read it once",
            "fix(nope): NOPE-T001 read it once",
            "fix(crl): P7S-T001 read it once",
            "fix(crl): CRL-T001 Read it once",
            "fix(crl): CRL-T01 read it once",
            "chore(crl): CRL-T001 read it once",
            "docs: Group the tasks",
            "read it once",
        ] {
            branch.commit_message(&format!("{subject}\n"));
            fails(branch.check(), "the subject is not");
        }
    }

    #[test]
    fn a_message_line_that_starts_with_a_hash_fails() {
        let branch = Branch::new("hash");
        branch.commit_message(&format!("{SUBJECT}\n\n#346 is the other one.\n"));
        fails(branch.check(), "starts with `#`");
    }

    #[test]
    fn a_name_the_tree_lacks_fails() {
        let branch = Branch::new("names");
        branch.commit_message(&format!(
            "{SUBJECT}\n\n`a_test_in_the_tree` and `rdp::a_test_in_the_tree()` hold, \
             as `MAX_NAMES` does.\n"
        ));
        passes(branch.check());
        for name in [
            "a_test_that_is_gone",
            "gone::a_test_that_is_gone()",
            "a_name_only_documents_write",
            "a_test_in_the",
        ] {
            branch.commit_message(&format!("{SUBJECT}\n\n`{name}` holds.\n"));
            fails(branch.check(), "which the tree lacks");
        }
    }

    #[test]
    fn a_count_needs_its_command() {
        let branch = Branch::new("counts");
        for body in [
            "`cargo test --locked` prints 3 tests.",
            "`make verdict-report` moves 3 cases.",
            "`grep -c fn engine/src/lib.rs` prints 3 tests.",
            "`CARGO_TERM_COLOR=never cargo test` prints 3 tests.",
            "`bash scripts/status.sh` lists 3 cases.",
            "`RUSTFLAGS=\"-D warnings\" cargo test` prints 3 tests.",
            "`scripts/status.sh` lists 3 cases.",
            "`./fuzz/check.sh` reads 3 fixtures.",
            "RFC 5280 test vectors, the TEST-T031 cases and x509 cases.",
            "See PR #346 tests, exit 3 cases, Step 6 fixtures and round 2 cases.",
            "It adds 64 test files and keeps 3 of the cases.",
            "```make pr-check``` is inline, and so is nothing after it.",
            "Past exit 2 cases, step 2 cases, round 2 cases, item 2 cases, \
             section 2 cases, rule 2 cases, stage 2 cases, line 2 cases, \
             RFC 2 cases, PR 2 cases, code 2 cases and version 2 cases.",
            "Exit code 3 when tests cannot run.",
            "It is 3 if tests fail, 3 while tests run.",
            "`gh api x` prints 3 tests.",
            "`sh fuzz/check.sh` reads 3 fixtures.",
            "`rg -c fn` prints 3 tests.",
            "`python3 -I count.py` prints 3 cases.",
            "`cargo test --locked` prints 3\ntests.",
            "- it keeps 3\n- tests of it",
            "* it keeps 3\n* tests of it",
            "1. it keeps 3\n2. tests of it",
            "`scripts/count.py` lists 3 cases.",
            "`./count` lists 3 cases.",
            "It says ```adds 3 cases``` and no more.",
            "That is what rule 4 covers\ncases by.",
            "It moved 3, tests aside.",
            "It reads 3 (PKCS#7), cases aside.",
            "`fuzz/check.sh` reads 3 fixtures.",
            "`git ls-files` lists 3 fixtures.",
            "It says `adds 3 cases` and no more.",
            "It says `the run\nadds 3 cases` and no more.",
            "  ```text\n  3 tests\n  ```",
            "The bound is `3 cases`.",
            "```text\n3 tests\n```",
            "Owner: 2026-12-22: \"keep the 3 cases\"",
        ] {
            branch.commit_message(&format!("{SUBJECT}\n\n{body}\n"));
            passes(branch.check());
        }
        for body in [
            "It adds 3 tests.",
            "It moves 14 new cases.",
            "Cases: 2 fixtures",
            "1 test of `a_test_in_the_tree`.",
            "It adds 3 spec cases.",
            "It adds 3 new test fixtures.",
            "It adds 3 new\ncases.",
            "It adds 3 SHA-256 fixtures.",
            "It adds 3 x509 cases.",
            "It adds 3 MSI/MSP cases.",
            "It adds 3 PKCS#7 cases.",
            "It adds 3 **new** tests.",
            "It adds 3 failing Tests.",
            "It adds (3 bad fixtures).",
            "It adds 3\ntests.",
            "```make pr-check``` is inline.\nIt adds 3 tests.",
            "It adds 3 new test cases.",
            "It adds 3 test fixtures.",
            "It adds **3** tests.",
            "The `x` check adds 3 tests.",
            "It adds 1 fixture.",
            "It adds 1,000 tests.",
            "It adds 3 \ntests.",
            "It adds 3 `engine`\ntests.",
            "`a\nb` adds 3 tests, as `c` does.",
        ] {
            branch.commit_message(&format!("{SUBJECT}\n\n{body}\n"));
            fails(branch.check(), "a count with no command");
        }
    }

    #[test]
    fn the_subject_is_read_for_no_count() {
        let branch = Branch::new("subject-count");
        branch.commit_message("fix(crl): CRL-T001 keep 3 cases\n");
        passes(branch.check());
    }

    #[test]
    fn a_code_block_is_closed() {
        let branch = Branch::new("fence");
        branch.commit_message(&format!("{SUBJECT}\n\n```text\nIt adds 3 tests.\n"));
        fails(branch.check(), "a code block that is not closed");
        branch.commit_message(&format!("{SUBJECT}\n"));
        fails(
            branch.check_pull(SUBJECT, "## Outcome\n```text\nIt adds 3 tests.\n"),
            "a code block that is not closed",
        );
    }

    #[test]
    fn a_text_check_that_cannot_run_is_no_pass() {
        let branch = Branch::new("awk");
        let found = Command::new("sh")
            .args(["-c", "command -v awk"])
            .output()
            .expect("sh runs");
        let awk = String::from_utf8(found.stdout).unwrap();
        // The text checks alone pass `awk` a variable.
        let shim = branch.top.join("bin/awk");
        write(
            &shim,
            &format!(
                "#!/bin/sh\n[ \"$1\" != -v ] || exit 2\nexec {} \"$@\"\n",
                awk.trim()
            ),
        );
        std::fs::set_permissions(&shim, std::fs::Permissions::from_mode(0o755)).unwrap();
        let mut path = shim.parent().unwrap().as_os_str().to_owned();
        path.push(":");
        path.push(std::env::var_os("PATH").unwrap());
        let (code, printed) = branch.check_with("#!/bin/sh\n", &[("PATH", Path::new(&path))]);
        assert_eq!(code, Some(3), "{printed}");
        assert!(printed.contains("awk failed"), "{printed}");
    }

    #[test]
    fn a_count_in_the_description_needs_its_command() {
        let branch = Branch::new("description-counts");
        passes(branch.check_pull(
            SUBJECT,
            "## Owner’s answers\n- 2026-12-22: \"keep the 3 cases\"\n\n\
             ## Review ledger\n- round 1: says 3 cases where there are 4\n\n\
             ## Checks\n- `cargo test --locked`: 900 tests pass\n",
        ));
        // A blank line ends what a wrapped count is read over.
        passes(branch.check_pull(SUBJECT, "## Outcome\nIt keeps 3\n\ntests stay.\n"));
        fails(
            branch.check_pull(SUBJECT, "## Outcome\nIt adds 3 tests.\n"),
            "a count with no command",
        );
        // Text before the first heading is read too.
        fails(
            branch.check_pull(SUBJECT, "It adds 3 tests.\n"),
            "a count with no command",
        );
    }

    #[test]
    fn a_field_is_five_lines_or_a_list() {
        let branch = Branch::new("fields");
        let items = "- one\n- two\n- three\n- four\n- five\n- six";
        let starred = items.replace("- ", "* ");
        let numbered = "1. one\n2. two\n3. three\n4. four\n5. five\n6. six";
        let prose = "one\ntwo\nthree\nfour\nfive\nsix";
        for body in [
            items.to_owned(),
            format!("Cases:\n{items}"),
            starred,
            numbered.to_owned(),
            "one\ntwo\nthree\nfour\nfive".to_owned(),
            "one\ntwo\nthree\nEntries: d\ne\nf".to_owned(),
            "one\ntwo\nthree\nAlso finishes: d\ne\nf".to_owned(),
            "one\ntwo\nthree\nFollow-ups: d\ne\nf".to_owned(),
            "one\ntwo\nthree\n\nfour\nfive\nsix".to_owned(),
            "one\ntwo\nthree\nfour\nfive\n---".to_owned(),
            "one\ntwo\nthree\nfour\nfive\n_Generated by [Claude Code](x)_".to_owned(),
            "one\ntwo\nthree\nfour\nfive\n\
             🤖 Generated with [Claude Code](https://claude.com/claude-code)\n\
             https://claude.ai/code/session_1"
                .to_owned(),
            // Two fields, of a label each; the attribution lines are none.
            "Entries: a\nb\nc\nCases: d\ne\nf".to_owned(),
            "a\n\nCo-Authored-By: a\nCo-Authored-By: b\nCo-Authored-By: c\n\
             Co-Authored-By: d\nCo-Authored-By: e\nClaude-Session: f"
                .to_owned(),
        ] {
            branch.commit_message(&format!("{SUBJECT}\n\n{body}\n"));
            passes(branch.check());
        }
        for body in [prose.to_owned(), format!("Cases:\n{items}\n  wrapped")] {
            branch.commit_message(&format!("{SUBJECT}\n\n{body}\n"));
            fails(branch.check(), "over five lines");
        }
        branch.commit_message(&format!("{SUBJECT}\n"));
        // The footer a host puts under a description in place of ours.
        passes(branch.check_pull(
            SUBJECT,
            "## Checks\n- a\n- b\n- c\n- d\n\nhttps://claude.ai/code/session_1\n\n\
             ---\n_Generated by [Claude Code](https://claude.ai/code)_\n",
        ));
        // Each section is a field of its own.
        passes(branch.check_pull(
            SUBJECT,
            "## Outcome\none\ntwo\nthree\n## Checks\nfour\nfive\nsix\n",
        ));
        // A heading that says more names the same section.
        passes(branch.check_pull(
            SUBJECT,
            &format!(
                "## Verdict report (`make verdict-report`)\nhead: a, inputs {}\n{prose}\n\
                 ## Review ledger of the rounds\n{prose}\n",
                branch.inputs(Some("HEAD"))
            ),
        ));
        passes(branch.check_pull(
            SUBJECT,
            &format!(
                "## Follow-ups\n{items}\n\n## Verdict report\nbase: x\nhead: a, inputs {}\n\
                 {prose}\n\n## Outcome\n```text\n{prose}\n```\n",
                branch.inputs(Some("HEAD"))
            ),
        ));
        fails(
            branch.check_pull(SUBJECT, &format!("## Outcome\n{prose}\n")),
            "over five lines",
        );
        // A blank line does not split a description's field.
        fails(
            branch.check_pull(SUBJECT, "## Outcome\none\ntwo\nthree\n\nfour\nfive\nsix\n"),
            "over five lines",
        );
    }

    #[test]
    fn the_title_is_the_subject() {
        let branch = Branch::new("title");
        fails(
            branch.check_pull("fix(crl): CRL-T001 read it", ""),
            "the pull request's title",
        );
    }

    #[test]
    fn a_verdict_report_of_other_inputs_fails() {
        let branch = Branch::new("report");
        let report = |inputs: &str| {
            format!(
                "## Verdict report\r\n```text\r\nbase: merge-base of origin/main and HEAD, abc\r\n\
                 head: abc, inputs {inputs}\r\nverdict changes: 0\r\n```\r\n"
            )
        };
        let inputs = branch.inputs(None);
        assert_eq!(inputs, branch.inputs(Some("HEAD")));
        passes(branch.check_pull(SUBJECT, &report(&inputs)));
        // A change to a document or to a test leaves the report current.
        for path in [
            "docs/a.md",
            "engine/tests/a.rs",
            "engine/src/tests.rs",
            "engine/src/tests/a.rs",
            "engine/src/trust/a/tests.rs",
            "src/tests/a.rs",
        ] {
            branch.file(path, "changed\n");
            assert_eq!(branch.inputs(None), inputs, "{path}");
            branch.git(&["add", "-A"]);
            branch.commit_message(&format!("{SUBJECT}\n"));
            passes(branch.check_pull(SUBJECT, &report(&inputs)));
        }
        // A change to the verifier, a case or a fixture does not.
        for path in [
            "engine/src/lib.rs",
            "engine/Cargo.toml",
            "src/main.rs",
            "Cargo.toml",
            "Cargo.lock",
            "tests/cases.json",
            "tests/cases.schema.json",
            "tests/fixtures/a",
            "tests/spec.rs",
            "tests/common/a.rs",
        ] {
            let before = branch.inputs(Some("HEAD"));
            branch.file(path, "changed\n");
            // Seen before it is committed, a new file included.
            assert_ne!(branch.inputs(None), before, "{path}");
            branch.git(&["add", "-A"]);
            branch.commit_message(&format!("{SUBJECT}\n"));
            fails(
                branch.check_pull(SUBJECT, &report(&before)),
                "the verdict report",
            );
        }
        // What is not committed is in the report's digest, and is said so.
        branch.file("tests/fixtures/stray", "a\n");
        let (_, printed) = branch.check_pull(SUBJECT, &report(&branch.inputs(None)));
        assert!(printed.contains("uncommitted"), "{printed}");
        std::fs::remove_file(branch.work.join("tests/fixtures/stray")).unwrap();
        // The caller's index is not touched, and an ignored file is none.
        branch.file("src/staged.rs", "a\n");
        branch.git(&["add", "src/staged.rs"]);
        branch.file("src/staged.rs", "b\n");
        branch.inputs(None);
        assert_eq!(branch.git(&["show", ":src/staged.rs"]), "a");
        branch.git(&["rm", "-q", "-f", "src/staged.rs"]);
        branch.file(".gitignore", "*.ignored\n");
        let before_ignored = branch.inputs(None);
        branch.file("tests/fixtures/a.ignored", "a\n");
        assert_eq!(branch.inputs(None), before_ignored);
        // So does a file taken away.
        let before = branch.inputs(None);
        std::fs::remove_file(branch.work.join("tests/spec.rs")).unwrap();
        assert_ne!(branch.inputs(None), before);
        // Another checkout beside the inputs is not read.
        branch.git(&["init", "-q", "a-reference-clone"]);
        branch.inputs(None);
        // A report pasted without its heading is read too.
        fails(
            branch.check_pull(SUBJECT, "base: merge-base of origin/main and HEAD, abc\n"),
            "the verdict report",
        );
        // One that names no inputs cannot be told to be current.
        fails(
            branch.check_pull(SUBJECT, "## Verdict report\nbase: abc\n"),
            "the verdict report",
        );
    }

    #[test]
    fn the_pull_request_is_that_of_the_branch_pushed_to() {
        let branch = Branch::new("upstream");
        branch.git(&["push", "-q", "-u", "origin", "a-task"]);
        branch.git(&["branch", "-m", "another-name"]);
        fails(
            branch.check_pull("fix(crl): CRL-T001 read it", ""),
            "the pull request's title",
        );
        // So it is once amended, as before a push.
        branch.commit_message(&format!("{SUBJECT}\n\nAmended.\n"));
        fails(
            branch.check_pull("fix(crl): CRL-T001 read it", ""),
            "the pull request's title",
        );
    }

    #[test]
    fn a_branch_stacked_on_another_is_not_taken_for_it() {
        let branch = Branch::new("stacked");
        branch.git(&["push", "-q", "origin", "a-task"]);
        branch.git(&[
            "checkout",
            "-q",
            "--track",
            "-b",
            "a-child",
            "origin/a-task",
        ]);
        branch.git(&["commit", "-q", "--allow-empty", "-m", SUBJECT]);
        // The parent's pull request is there to be taken, were it asked for.
        let (_, printed) = branch.check_with(
            "#!/bin/sh\ncase \"$2\" in *:a-task) printf '7\\nanother title\\n' ;; esac\n",
            &[],
        );
        assert!(
            printed.contains("no open pull request for a-child"),
            "{printed}"
        );
    }

    #[test]
    fn a_branch_with_its_own_pull_request_is_not_taken_for_its_upstream() {
        let branch = Branch::new("own-name");
        branch.git(&["push", "-q", "origin", "a-task"]);
        branch.git(&[
            "checkout",
            "-q",
            "--track",
            "-b",
            "a-child",
            "origin/a-task",
        ]);
        // The upstream is left behind, as a squash-merged parent is.
        branch.commit_message(&format!("{SUBJECT}\n\nRebased.\n"));
        // The upstream's pull request has the subject as its title, so it
        // would pass, were it asked first.
        let gh = format!(
            "#!/bin/sh\ncase \"$2\" in\n\
             *:a-child) printf '8\\nanother title\\n' ;;\n\
             *:a-task) printf '7\\n{SUBJECT}\\n' ;;\n\
             esac\n"
        );
        let (code, printed) = branch.check_with(&gh, &[]);
        assert_eq!(code, Some(1), "{printed}");
        assert!(printed.contains("the pull request's title"), "{printed}");
    }

    #[test]
    fn an_upstream_that_is_main_is_not_asked_for() {
        let branch = Branch::new("on-main");
        branch.git(&["checkout", "-q", "main"]);
        branch.git(&["commit", "-q", "--allow-empty", "-m", "moved"]);
        branch.git(&["push", "-q", "origin", "main"]);
        branch.git(&["checkout", "-q", "a-task"]);
        // Main has moved, so the head has not only gone past it.
        branch.git(&["branch", "-q", "--set-upstream-to=origin/main"]);
        fails(
            branch.check_with(
                "#!/bin/sh\ncase \"$2\" in *:main) printf '7\\nanother title\\n' ;; esac\n",
                &[],
            ),
            "main has moved",
        );
    }

    #[test]
    fn a_description_file_is_read_in_place_of_the_pull_requests() {
        let branch = Branch::new("file");
        let file = branch.top.join("description.md");
        std::fs::write(&file, "It adds 3 tests.\n").unwrap();
        let variables = [("PR_CHECK_DESCRIPTION", file.as_path())];
        fails(
            branch.check_with("#!/bin/sh\nexit 0\n", &variables),
            "a count with no command",
        );
        std::fs::write(&file, "## Outcome\nOne read.\n").unwrap();
        passes(branch.check_with("#!/bin/sh\nexit 0\n", &variables));
        // With a pull request open, as at every push after the claim: the
        // file is read for its body, and its title is still compared.
        passes(branch.check_pull_with(SUBJECT, "It adds 3 tests.\n", &variables));
        std::fs::write(&file, "It adds 3 tests.\n").unwrap();
        fails(
            branch.check_pull_with(SUBJECT, "## Outcome\nOne read.\n", &variables),
            "a count with no command",
        );
        std::fs::write(&file, "## Outcome\nOne read.\n").unwrap();
        fails(
            branch.check_pull_with("fix(crl): CRL-T001 read it", "", &variables),
            "the pull request's title",
        );
        let missing = branch.top.join("no-such-file");
        fails(
            branch.check_with(
                "#!/bin/sh\nexit 0\n",
                &[("PR_CHECK_DESCRIPTION", missing.as_path())],
            ),
            "no description file",
        );
    }

    #[test]
    fn what_could_not_be_read_is_said_and_is_no_pass() {
        let branch = Branch::new("unread");
        let (code, printed) = branch.check_with("#!/bin/sh\nexit 1\n", &[]);
        assert_eq!(code, Some(3), "{printed}");
        assert!(printed.contains("NOT CHECKED: "), "{printed}");
        let missing = Path::new("no-such-gh");
        let (code, printed) = branch.check_with("", &[("PR_CHECK_GH", missing)]);
        assert_eq!(code, Some(3), "{printed}");
        // A failure beside it is a failure.
        branch.git(&["commit", "-q", "--allow-empty", "-m", SUBJECT]);
        let (code, printed) = branch.check_with("#!/bin/sh\nexit 1\n", &[]);
        assert_eq!(code, Some(1), "{printed}");
        branch.git(&["reset", "-q", "--hard", "HEAD~1"]);
        // On no branch, the pull request is not looked for.
        branch.git(&["checkout", "-q", "--detach"]);
        let (code, printed) = branch.check();
        assert_eq!(code, Some(3), "{printed}");
        assert!(printed.contains("HEAD is on no branch"), "{printed}");
        branch.git(&["checkout", "-q", "a-task"]);
        // Main not fetched: the last one fetched is compared, and it is said.
        branch.git(&["remote", "set-url", "origin", "../gone.git"]);
        let (code, printed) = branch.check();
        assert_eq!(code, Some(3), "{printed}");
        assert!(printed.contains("main was not fetched"), "{printed}");
        // Never fetched, there is nothing to compare with.
        branch.git(&["update-ref", "-d", "refs/remotes/origin/main"]);
        let (code, printed) = branch.check();
        assert_eq!(code, Some(3), "{printed}");
        assert!(printed.contains("there is no origin/main"), "{printed}");
    }
}
