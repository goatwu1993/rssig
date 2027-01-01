//! BUILD-T033: `scripts/pr-check.sh` (`make pr-check`) fails a branch for
//! each thing it checks, and passes one that breaks none. Each test builds a
//! repository of its own, with a bare `origin`, and stands a script in for
//! `gh`. The form of a description has its own tests (`forms.rs`).

use std::path::Path;

#[cfg(unix)]
use crate::tasks::scratch_path;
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

/// DOC-T040: CI makes the report of a pull request's head itself, against
/// the pull request's base, and ends it with the line up to which
/// `scripts/ci-state.sh` reads the job's log. It has no run
/// on main, where the wait for a merge commit's checks would read one.
#[test]
fn the_workflow_makes_the_report_the_script_reads() {
    let workflow = read(".github/workflows/verdict.yml");
    for needed in [
        "\non:\n  pull_request:\n\npermissions:\n  contents: read\n\nconcurrency:",
        "    name: Verdict report\n",
        "          ref: ${{ github.event.pull_request.head.sha }}\n",
        "          fetch-depth: 0\n",
        "          BASE_REF: ${{ github.base_ref }}\n",
        "          make -s verdict-report VERDICT_BASE=\"origin/$BASE_REF\"\n",
        "          echo \"verdict report: end\"\n",
    ] {
        assert!(workflow.contains(needed), "the workflow lacks {needed:?}");
    }
    assert!(
        read("Makefile").contains("\tscripts/verdict-report.sh $(VERDICT_BASE)\n"),
        "the target passes the base on"
    );
    assert!(
        read("scripts/verdict-report.sh").contains("echo \"base: merge-base of "),
        "the report's first line"
    );
}

#[cfg(unix)]
mod on_a_branch {
    use std::{
        path::PathBuf,
        process::{Command, Output},
    };

    use super::{Path, read, root, scratch_path};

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

    /// The form of a description whose commit changes this path, with this
    /// outcome and what follows its fields.
    fn form(path: &str, outcome: &str, rest: &str) -> String {
        format!(
            "```yaml\ntask: CRL-T001\noutcome: {outcome}\nchanges:\n  - path: {path}\n    \
             what: the read\nmust_not_change: [any verdict]\nverdict_moves: none\n\
             owner_answers: []\ndecided_without_asking: []\nfollow_ups: []\n\
             not_checked: []\ndone_when:\n  \
             - item: it reads once\n    shown: a_test_in_the_tree\n```\n\n\
             ## Review ledger\n\n| Round | Head | Reviewer | Found | Fixed or tracked |\n\
             |---|---|---|---|---|\n{rest}"
        )
    }

    /// The description of the branch of `Branch::new`.
    fn body(outcome: &str) -> String {
        form("engine/src/lib.rs", outcome, "")
    }

    impl Branch {
        /// The commit changes product code.
        fn new(name: &str) -> Self {
            let branch = Branch::based(name);
            branch.file("engine/src/lib.rs", "fn a_test_in_the_tree() { }\n");
            branch.git(&["add", "-A"]);
            branch.commit_message(&format!("{SUBJECT}\n\nOne read, not two.\n"));
            branch
        }

        /// A repository with `main` pushed and the task's branch checked
        /// out, nothing committed on it yet.
        fn based(name: &str) -> Self {
            let top = scratch_path(&format!("pr-check-{name}"));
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
                "# a comment\nscopes:\n  crl:\n    kind: decision\n  tsa:\n    kind: decision\n  p7s:\n    kind: format\n",
            );
            branch.file("engine/src/lib.rs", "fn a_test_in_the_tree() {}\n");
            branch.file("notes.md", "`a_name_only_documents_write`\n");
            branch.file("docs/decisions.md", "# Decision indexes\n");
            branch.file("docs/crl.md", "### CRL-001: a rule\n");
            branch.git(&["add", "-A"]);
            branch.git(&["commit", "-q", "-m", "base"]);
            branch.git(&["push", "-q", "origin", "main"]);
            branch.git(&["checkout", "-q", "-b", "a-task"]);
            branch
        }

        /// The branch's commit, amended to hold this file too.
        fn amend_with(&self, path: &str, text: &str) {
            self.file(path, text);
            self.git(&["add", "-A"]);
            self.git(&["commit", "-q", "--amend", "--no-edit"]);
        }

        /// Main moves past the branch by a commit that writes this file.
        fn main_moves(&self, path: &str, text: &str) {
            self.main_moves_in(&[(path, text)]);
        }

        /// The same for several files; one with no text is removed.
        fn main_moves_in(&self, files: &[(&str, &str)]) {
            self.git(&["checkout", "-q", "main"]);
            for (path, text) in files {
                if text.is_empty() {
                    std::fs::remove_file(self.work.join(path)).unwrap();
                } else {
                    self.file(path, text);
                }
            }
            self.git(&["add", "-A"]);
            self.git(&["commit", "-q", "-m", "moved"]);
            self.git(&["push", "-q", "origin", "main"]);
            // The script fetches: the local record of main is put back.
            self.git(&["update-ref", "refs/remotes/origin/main", "HEAD~1"]);
            self.git(&["checkout", "-q", "a-task"]);
            // The local branch stays behind, so it is not the main the
            // script must read.
            self.git(&["update-ref", "refs/heads/main", "main~1"]);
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
            // Not written again while another run may start it.
            let path = self.top.join("gh");
            if std::fs::read(&path).ok().as_deref() != Some(gh.as_bytes()) {
                crate::stand_in(&path, gh);
            }
            let mut command = Command::new("bash");
            command
                .arg(root().join("scripts/pr-check.sh"))
                .env("PR_CHECK_ROOT", &self.work)
                .env("PR_CHECK_GH", &path)
                // This program, so that no test of it builds another.
                .env("PR_CHECK_FORM", std::env::current_exe().unwrap())
                .env_remove("PR_CHECK_DESCRIPTION")
                .env_remove("PR_CHECK_NUMBER")
                .env_remove("PR_CHECK_REBASED_FROM")
                .env_remove("PR_CHECK_RENUMBERED")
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
            self.check_pull_in(false, title, body, variables)
        }

        fn check_pull_in(
            &self,
            draft: bool,
            title: &str,
            body: &str,
            variables: &[(&str, &Path)],
        ) -> (Option<i32>, String) {
            let json = format!(
                r#"[{{"number": 7, "draft": {draft}, "title": {}, "body": {}}}]"#,
                serde_json::to_string(title).unwrap(),
                serde_json::to_string(body).unwrap()
            );
            write(&self.top.join("pulls.json"), &json);
            write(
                &self.top.join("pulls.txt"),
                &format!("{draft}\n{title}\n{body}\n"),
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
        let (code, printed) = branch.check_pull(SUBJECT, &body("One read."));
        assert!(printed.contains("description: words: "), "{printed}");
        passes((code, printed));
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

    /// Main may move past a branch: the script says so, and whether git
    /// merges the two.
    #[test]
    fn a_branch_main_has_moved_past_passes_and_is_told() {
        let branch = Branch::new("behind");
        branch.main_moves("moved.md", "moved\n");
        let (code, printed) = branch.check();
        assert!(printed.contains("no rebase is needed"), "{printed}");
        passes((code, printed));
        let branch = Branch::new("behind-conflict");
        branch.main_moves("engine/src/lib.rs", "fn mains() {}\n");
        let (code, printed) = branch.check();
        assert!(
            printed.contains("git does not merge the commit"),
            "{printed}"
        );
        passes((code, printed));
    }

    #[test]
    fn a_branch_that_shares_no_commit_with_main_fails() {
        let branch = Branch::new("orphan");
        branch.git(&["checkout", "-q", "--orphan", "another-history"]);
        branch.git(&["commit", "-q", "-m", SUBJECT]);
        fails(branch.check(), "HEAD shares no commit with origin/main");
        // There is no main to read a rebase or a renumbering against.
        branch.file("TODO.md", "| `CRL` | `CRL-T007` | CRL-T006 fix: Ours |\n");
        branch.git(&["add", "-A"]);
        let (_, printed) = branch.check_with(
            "#!/bin/sh\nexit 0\n",
            &[
                ("PR_CHECK_REBASED_FROM", Path::new("a-task")),
                ("PR_CHECK_RENUMBERED", Path::new("CRL-T005=CRL-T006")),
            ],
        );
        assert!(!printed.contains("takes a number"), "{printed}");
        assert!(!printed.contains("the rebase from"), "{printed}");
    }

    /// Release-please alone writes changelog lines (BUILD-T062, BUILD-T076).
    #[test]
    fn a_changelog_line_without_a_release_fails() {
        let branch = Branch::based("changelog");
        branch.git(&["checkout", "-q", "main"]);
        let head = "# Changelog\n\n## 0.1.0\n\n";
        branch.amend_with("CHANGELOG.md", &format!("{head}- Old.\n"));
        branch.git(&["push", "-q", "-f", "origin", "main"]);
        branch.git(&["checkout", "-q", "-B", "a-task", "main"]);
        branch.file("notes.md", "A note.\n");
        branch.git(&["add", "-A"]);
        branch.commit_message(&format!("{SUBJECT}\n"));
        passes(branch.check());
        branch.amend_with("CHANGELOG.md", &format!("{head}- Old, reworded.\n"));
        passes(branch.check());
        branch.amend_with("CHANGELOG.md", &format!("{head}- New.\n- Old.\n"));
        fails(branch.check(), "CHANGELOG.md gains a line");
        let release = format!("{head}## 0.2.0\n\n* New.\n");
        branch.amend_with("CHANGELOG.md", &format!("{release}- Old.\n"));
        fails(branch.check(), "CHANGELOG.md gains a line");
    }

    /// BUILD-T082: a line git writes at a conflict, left in the commit, is
    /// named with its file. A line that only looks like one passes.
    #[test]
    fn a_conflict_marker_left_in_the_commit_fails() {
        let branch = Branch::new("marker");
        // Built here: this file is searched too.
        let seven = |sign: &str| sign.repeat(7);
        for marker in [
            format!("{} HEAD", seven("<")),
            seven("<"),
            format!("{} 0123abc", seven("|")),
            seven("|"),
            seven("="),
            format!("{}\r", seven("=")),
            format!("{} 0123abc (fix: a subject)", seven(">")),
            seven(">"),
        ] {
            branch.amend_with("docs/crl.md", &format!("A rule.\n{marker}\nMore.\n"));
            fails(
                branch.check(),
                "a conflict marker is left in the commit: docs/crl.md:2",
            );
        }
        let (open, close) = (seven("<"), seven(">"));
        branch.amend_with("docs/crl.md", &format!("{open} HEAD\n{close} 0123abc\n"));
        fails(branch.check(), "docs/crl.md:1 docs/crl.md:2");
        // The commit is read, not what the checkout holds beside it.
        branch.file("docs/crl.md", "A rule.\n");
        fails(branch.check(), "docs/crl.md:1 docs/crl.md:2");
        branch.amend_with("docs/crl.md", "A rule.\n");
        branch.file("docs/crl.md", &format!("{open} HEAD\n"));
        passes(branch.check());
        for no_marker in [
            format!("    {open} HEAD"),
            format!("`{open} HEAD`"),
            format!("{open}HEAD"),
            format!("{close}HEAD"),
            format!("{}HEAD", seven("|")),
            format!("{} a title", seven("=")),
            "=".repeat(6),
            "=".repeat(8),
            format!("{} HEAD", "<".repeat(6)),
            format!("\0\n{open} HEAD"),
        ] {
            branch.amend_with("docs/crl.md", &format!("A rule.\n{no_marker}\nMore.\n"));
            passes(branch.check());
        }
    }

    /// The lists of what was over a limit when its check came lose lines and
    /// words, and gain neither.
    #[test]
    fn a_list_that_only_shrinks_has_not_grown() {
        for list in [
            "task-documents.txt",
            "task-entries.txt",
            "task-entry-widths.txt",
        ] {
            let path = format!("tests/repository/{list}");
            let branch = Branch::based("shrinks");
            branch.file(&path, "# a comment\n");
            branch.git(&["add", "-A"]);
            branch.commit_message(&format!("{SUBJECT}\n"));
            // Main has no such list: this commit brings it.
            branch.amend_with(&path, "# a comment\nold 9\nother 5\n");
            passes(branch.check());
            branch.git(&["push", "-q", "origin", "a-task:main"]);
            branch.git(&["commit", "-q", "--allow-empty", "-m", SUBJECT]);
            for same_or_less in ["# more\nold 9\nother 4\n", "\nold 9\n", ""] {
                branch.amend_with(&path, same_or_less);
                passes(branch.check());
            }
            for (more, name) in [
                ("old 10\nother 5\n", "old"),
                ("old 9\nnew 1\nother 5\n", "new"),
            ] {
                branch.amend_with(&path, more);
                let says = format!("{path} only shrinks, and has {name} added or raised");
                fails(branch.check(), &says);
            }
        }
    }

    /// Each problem that `forms.rs` finds is a failure, and a build of it
    /// that does not run is no pass.
    #[test]
    fn a_description_that_is_not_the_form_fails() {
        let branch = Branch::new("form");
        let good = body("One read.");
        let without = good.replace("not_checked: []\n", "");
        let says = "the description: the form has no `not_checked`";
        fails(branch.check_pull(SUBJECT, &without), says);
        let other = good.replace("CRL-T001", "CRL-T002");
        let says = "`task` is CRL-T002, and the subject's is CRL-T001";
        fails(branch.check_pull(SUBJECT, &other), says);
        fails(branch.check_pull(SUBJECT, ""), "has no description");
        let nothing = [("PR_CHECK_FORM", Path::new("true"))];
        let (code, printed) = branch.check_pull_with(SUBJECT, &good, &nothing);
        assert_eq!(code, Some(3), "{printed}");
        assert!(printed.contains("did not run"), "{printed}");
    }

    /// What is open keeps a pull request a draft.
    #[test]
    fn a_pull_request_out_of_draft_has_nothing_open() {
        let branch = Branch::new("open");
        let open = body("One read.").replace("shown: a_test_in_the_tree", "shown: not yet");
        let says = "`done_when` has `shown: not yet`";
        fails(branch.check_pull(SUBJECT, &open), says);
        let (code, printed) = branch.check_pull_in(true, SUBJECT, &open, &[]);
        let told = format!("not ready for review: {says}");
        assert!(printed.contains(&told), "{printed}");
        passes((code, printed));
    }

    /// `changes` names what the commit changes: a file or a directory.
    #[test]
    fn a_path_of_changes_is_one_the_commit_changes() {
        let branch = Branch::new("paths");
        for path in ["engine/src/lib.rs", "engine/", "engine/src/"] {
            passes(branch.check_pull(SUBJECT, &form(path, "One read.", "")));
        }
        for path in ["notes.md", "engine", "engine/src/lib", "src/"] {
            let says = format!("`changes` names {path}, which the commit leaves alone");
            let text = form(path, "One read.", "");
            fails(branch.check_pull(SUBJECT, &text), &says);
            // A draft may name what is still to be changed.
            let (code, printed) = branch.check_pull_in(true, SUBJECT, &text, &[]);
            let told = format!("not ready for review: {says}");
            assert!(printed.contains(&told), "{printed}");
            passes((code, printed));
        }
        // A moved file changes both of its paths.
        branch.git(&["mv", "docs/crl.md", "docs/moved.md"]);
        branch.git(&["commit", "-q", "--amend", "--no-edit"]);
        for path in ["docs/crl.md", "docs/moved.md"] {
            passes(branch.check_pull(SUBJECT, &form(path, "One read.", "")));
        }
    }

    /// The first commit of a pull request changes no file, and its form may
    /// name the task alone.
    #[test]
    fn a_claim_passes_with_its_task_alone() {
        let branch = Branch::based("claim");
        branch.git(&["commit", "-q", "--allow-empty", "-m", SUBJECT]);
        let claim = "```yaml\ntask: CRL-T001\n```\n";
        passes(branch.check_pull_in(true, SUBJECT, claim, &[]));
        // A whole form names paths the task will change.
        passes(branch.check_pull(SUBJECT, &body("One read.")));
        branch.amend_with("notes.md", "A note.\n");
        let (code, printed) = branch.check_pull(SUBJECT, claim);
        assert_eq!(code, Some(1), "{printed}");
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
        crate::stand_in(
            &shim,
            &format!(
                "#!/bin/sh\n[ \"$1\" != -v ] || exit 2\nexec {} \"$@\"\n",
                awk.trim()
            ),
        );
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
        // The owner's words and the ledger are not read.
        let quoted = "| 1 | 0123abc | Opus | says 3 cases where there are 4 | fixed |\n";
        let quoted = form("engine/src/lib.rs", "One read.", quoted).replace(
            "owner_answers: []",
            "owner_answers:\n  - date: 2026-12-22\n    question: which\n    \
                 answer: keep the 3 cases",
        );
        passes(branch.check_pull(SUBJECT, &quoted));
        // An item ends what a wrapped count is read over.
        let two = body("One read.").replace("[any verdict]", "[it keeps 3, tests stay]");
        passes(branch.check_pull(SUBJECT, &two));
        passes(branch.check_pull(SUBJECT, &body("\"`make quick` runs 3 tests.\"")));
        for counted in [
            body("It adds 3 tests."),
            body("One read.").replace("what: the read", "what: 3 new tests"),
            body("One read.").replace("[any verdict]", "[the 3 cases]"),
        ] {
            fails(
                branch.check_pull(SUBJECT, &counted),
                "a count with no command",
            );
        }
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
            format!(
                "Cases: one\nRenamed:\n{}",
                items.replace("- ", "- CRL-001 -> ")
            ),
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
    }

    #[test]
    fn the_title_is_the_subject() {
        let branch = Branch::new("title");
        fails(
            branch.check_pull("fix(crl): CRL-T001 read it", &body("One read.")),
            "the pull request's title",
        );
    }

    #[test]
    fn the_pull_request_is_that_of_the_branch_pushed_to() {
        let branch = Branch::new("upstream");
        branch.git(&["push", "-q", "-u", "origin", "a-task"]);
        branch.git(&["branch", "-m", "another-name"]);
        fails(
            branch.check_pull("fix(crl): CRL-T001 read it", &body("One read.")),
            "the pull request's title",
        );
        // So it is once amended, as before a push.
        branch.commit_message(&format!("{SUBJECT}\n\nAmended.\n"));
        fails(
            branch.check_pull("fix(crl): CRL-T001 read it", &body("One read.")),
            "the pull request's title",
        );
    }

    /// As before a merge: a branch of another name finds no pull request by
    /// itself, and then nothing says what is open.
    #[test]
    fn a_pull_request_given_by_number_is_read_or_it_fails() {
        let branch = Branch::new("number");
        branch.git(&["branch", "-m", "another-name"]);
        let gh = |body: &str| {
            format!(
                "#!/bin/sh\n[ \"$2\" = repos/an-owner/a-name/pulls/7 ] || exit 1\n\
                 case \"$4\" in '\"\\(.draft)'*) ;; *) exit 1 ;; esac\n\
                 cat <<'E'\nfalse\n{SUBJECT}\n{body}\nE\n"
            )
        };
        let check =
            |gh: &str, number| branch.check_with(gh, &[("PR_CHECK_NUMBER", Path::new(number))]);
        let good = body("One read.");
        let (code, printed) = check(&gh(&good), "7");
        assert!(printed.contains("description: words: "), "{printed}");
        passes((code, printed));
        fails(
            check(&gh(&good.replace("a_test_in_the_tree", "not yet")), "7"),
            "`done_when` has `shown: not yet`, and the pull request is out of draft",
        );
        fails(
            check(&gh(&good), "8"),
            "the pull request 8 could not be read",
        );
        fails(
            check("#!/bin/sh\nexit 0\n", "7"),
            "the pull request 7 could not",
        );
        // On no branch too, as in a worktree of the head.
        branch.git(&["checkout", "-q", "--detach"]);
        passes(check(&gh(&good), "7"));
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
            "#!/bin/sh\ncase \"$2\" in *:a-task) printf 'true\\nanother title\\n' ;; esac\n",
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
             *:a-child) printf 'true\\nanother title\\n' ;;\n\
             *:a-task) printf 'true\\n{SUBJECT}\\n' ;;\n\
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
        passes(branch.check_with(
            "#!/bin/sh\ncase \"$2\" in *:main) printf 'true\\nanother title\\n' ;; esac\n",
            &[],
        ));
    }

    #[test]
    fn a_description_file_is_read_in_place_of_the_pull_requests() {
        let branch = Branch::new("file");
        let file = branch.top.join("description.md");
        let (good, bad) = (body("One read."), body("It adds 3 tests."));
        std::fs::write(&file, &bad).unwrap();
        let variables = [("PR_CHECK_DESCRIPTION", file.as_path())];
        fails(
            branch.check_with("#!/bin/sh\nexit 0\n", &variables),
            "a count with no command",
        );
        std::fs::write(&file, &good).unwrap();
        passes(branch.check_with("#!/bin/sh\nexit 0\n", &variables));
        // With a pull request open, as at every push after the claim: the
        // file is read for its body, and its title is still compared.
        passes(branch.check_pull_with(SUBJECT, &bad, &variables));
        fails(
            branch.check_pull_with("fix(crl): CRL-T001 read it", "", &variables),
            "the pull request's title",
        );
        std::fs::write(&file, &bad).unwrap();
        fails(
            branch.check_pull_with(SUBJECT, &good, &variables),
            "a count with no command",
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

    /// The task list, with these rows of the number table and these entries,
    /// and a table that is not the numbers'.
    fn todo(rows: &str, entries: &str) -> String {
        format!(
            "# Tasks\n\n### Next task numbers\n\nThe next number.\n\n\
             | Scope | Next ID | Last taken |\n|---|---|---|\n{rows}\n\
             ## P0\n\n| A | B |\n|---|---|\n| `one` | two |\n\n\
             - [ ] **CRL-T004** fix: An old task.\n\
             - [ ] **TSA-T001** fix: Another scope's.\n{entries}{LATER}"
        )
    }

    const LATER: &str = "\n## P1\n\n- Later.\n";
    const TSA_ROW: &str = "| `TSA` | `TSA-T002` | TSA-T001 fix: An old task |\n";
    const CRL_ROW: &str = "| `CRL` | `CRL-T005` | CRL-T004 fix: An old task |\n";

    /// A branch that adds a task, and the head it had before main
    /// moved.
    struct Rebase {
        branch: Branch,
        old: String,
    }

    impl Rebase {
        /// The commit takes this number for a new task with a document, and
        /// lists it in the milestone. Main then writes these files.
        fn new(name: &str, main: &[(&str, &str)]) -> Self {
            let branch = Branch::based(name);
            branch.git(&["checkout", "-q", "main"]);
            branch.file(".gitattributes", &read(".gitattributes"));
            branch.file(
                "TODO.md",
                &todo(&format!("{CRL_ROW}{TSA_ROW}"), "- One.\n- Two.\n- Three.\n"),
            );
            branch.file("milestones/0.1.0.txt", "required CRL-T002\n");
            branch.file("milestones/0.2.0.txt", "required CRL-T001\n");
            branch.git(&["add", "-A"]);
            branch.git(&["commit", "-q", "-m", "lists"]);
            branch.git(&["push", "-q", "origin", "main"]);
            branch.git(&["checkout", "-q", "-B", "a-task", "main"]);
            branch.file("notes.md", "A note.\n");
            let old = Rebase::write(&branch, "CRL-T005");
            branch.main_moves_in(main);
            branch.git(&["fetch", "-q", "origin", "main"]);
            Rebase { branch, old }
        }

        /// The branch's commit, amended to hold its lines of each list with
        /// the new task under this ID, on what main holds in the table.
        fn write(branch: &Branch, id: &str) -> String {
            let next = format!("CRL-T{:03}", id[5..].parse::<u32>().unwrap() + 1);
            let row = format!("| `CRL` | `{next}` | {id} fix: Ours |\n");
            let lower = id.to_lowercase();
            branch.file(
                "TODO.md",
                &todo(
                    &format!("{row}{TSA_ROW}"),
                    &format!("- One.\n- Two.\n- Three.\n- [ ] **{id}** fix: Ours, in docs/tasks/{lower}.md,\n  which goes on.\n"),
                ),
            );
            branch.file(&format!("docs/tasks/{lower}.md"), &format!("# {id} Ours\n"));
            branch.file(
                "milestones/0.2.0.txt",
                &format!("required CRL-T001\nif-ready {id}\n"),
            );
            branch.file(
                &format!("docs/{lower}-notes.md"),
                "Named for the task alone.\n",
            );
            branch.file("docs/links.md", &format!("[Ours](tasks/{lower}.md)\n"));
            branch.git(&["add", "-A"]);
            branch.commit_message(&Rebase::message(id));
            branch.git(&["rev-parse", "HEAD"])
        }

        fn message(id: &str) -> String {
            format!("{SUBJECT}\n\nOne read, not two.\n\nFollow-ups: {id}\n")
        }

        /// Rebases on main and resolves what is in conflict, or changes what
        /// is not, by writing these files.
        fn resolve(&self, files: &[(&str, &str)]) {
            let branch = &self.branch;
            branch.git(&["checkout", "-q", "-B", "a-task", &self.old]);
            let done = isolate(
                Command::new("git")
                    .args(["rebase", "-q", "origin/main"])
                    .current_dir(&branch.work),
            )
            .output()
            .expect("git runs");
            for (path, text) in files {
                branch.file(path, text);
            }
            branch.git(&["add", "-A"]);
            if done.status.success() {
                branch.git(&["commit", "-q", "--amend", "--no-edit"]);
            } else {
                branch.git(&["-c", "core.editor=true", "rebase", "--continue"]);
            }
        }

        /// Main took the new task's number and wrote an entry where the
        /// commit writes its own; and the commit's note says this.
        fn taken(name: &str, note: &str) -> Self {
            let row = "| `CRL` | `CRL-T006` | CRL-T005 fix: Main's |\n";
            let entries = format!("- One.\n- Two.\n- Three.\n{MAINS_TASK}");
            Rebase::taken_by(name, note, &todo(&format!("{row}{TSA_ROW}"), &entries))
        }

        fn taken_by(name: &str, note: &str, list: &str) -> Self {
            let mut rebase = Rebase::new(
                name,
                &[
                    ("TODO.md", list),
                    ("docs/tasks/crl-t005.md", "# CRL-T005 Main's\n"),
                ],
            );
            rebase.amend_old("notes.md", note);
            rebase
        }

        /// The commit before the rebase, amended to hold this file.
        fn amend_old(&mut self, path: &str, text: &str) {
            let branch = &self.branch;
            branch.git(&["checkout", "-q", "-B", "a-task", &self.old]);
            branch.amend_with(path, text);
            self.old = branch.git(&["rev-parse", "HEAD"]);
        }

        /// The commit on the new main, its new task under the next number,
        /// and then this edit.
        fn renumber(&self, edit: &dyn Fn()) {
            let branch = &self.branch;
            branch.git(&["checkout", "-q", "-B", "a-task", "origin/main"]);
            branch.git(&["checkout", "-q", &self.old, "--", "notes.md"]);
            Rebase::write(branch, "CRL-T006");
            self.entries(&format!(
                "{MAINS_TASK}- [ ] **CRL-T006** fix: Ours, in docs/tasks/crl-t006.md,\n  \
                 which goes on.\n"
            ));
            edit();
            branch.git(&["add", "-A"]);
            branch.git(&["commit", "-q", "--amend", "--no-edit"]);
        }

        /// Writes these entries after the others of the task list.
        fn entries(&self, entries: &str) {
            let todo = std::fs::read_to_string(self.branch.work.join("TODO.md")).unwrap();
            let others = todo.split_inclusive("- Three.\n").next().unwrap();
            self.branch
                .file("TODO.md", &format!("{others}{entries}{LATER}"));
        }

        /// The script on the rebase with these variables beside, `gh`
        /// finding no pull request.
        fn run(&self, variables: &[(&str, &str)]) -> (Option<i32>, String) {
            let mut all = vec![("PR_CHECK_REBASED_FROM", Path::new(&self.old))];
            all.extend(
                variables
                    .iter()
                    .map(|(name, value)| (*name, Path::new(*value))),
            );
            self.branch.check_with("#!/bin/sh\nexit 0\n", &all)
        }

        /// The files the script says were in conflict, those it says are by
        /// hand, and all it printed.
        #[track_caller]
        fn facts(&self) -> (Vec<String>, Vec<String>, String) {
            let (code, printed) = self.run(&[]);
            passes((code, printed.clone()));
            let base = self.branch.git(&["merge-base", "origin/main", "HEAD"]);
            let from = format!("rebase: from {} onto {base}\n", self.old);
            assert!(printed.contains(&from), "{printed}");
            let named = |fact: &str| {
                printed
                    .lines()
                    .filter_map(|line| line.strip_prefix(fact).map(str::to_owned))
                    .collect()
            };
            let conflict = named("rebase: in conflict: ");
            (conflict, named("rebase: by hand: "), printed.clone())
        }
    }

    const MAINS_TASK: &str = "- [ ] **CRL-T005** fix: Main's,\n  which goes on too.\n";
    const PAIR: &str = "CRL-T005=CRL-T006";
    const WHOLE: &str = "rebase: read this whole, from git's own merge to the head:\n";

    /// DOC-T060: a rebase git makes by itself has nothing in conflict and
    /// nothing by hand, and there is nothing to read. Not asked, the script
    /// says nothing of a rebase.
    #[test]
    fn a_clean_rebase_has_nothing_by_hand() {
        let rebase = Rebase::new("rebase-clean", &[("moved.md", "moved\n")]);
        rebase.resolve(&[]);
        let (conflict, by_hand, printed) = rebase.facts();
        assert_eq!(conflict, ["nothing"], "{printed}");
        assert_eq!(by_hand, ["nothing"], "{printed}");
        for other in [WHOLE, "diff --git", "the message"] {
            assert!(!printed.contains(other), "{other}: {printed}");
        }
        let (code, printed) = rebase.branch.check();
        assert!(!printed.contains("rebase:"), "{printed}");
        passes((code, printed));
        // Another check that could not run takes no fact away.
        let from = [("PR_CHECK_REBASED_FROM", Path::new(&rebase.old))];
        let (code, printed) = rebase.branch.check_with("#!/bin/sh\nexit 1\n", &from);
        assert_eq!(code, Some(3), "{printed}");
        assert!(printed.contains("rebase: by hand: nothing\n"), "{printed}");
    }

    /// Each file git could not merge is named, and what the head holds in its
    /// place is shown against both sides as git left them.
    #[test]
    fn a_conflict_solved_by_hand_is_printed_with_its_diff() {
        let row = "| `CRL` | `CRL-T005` | CRL-T004 fix: Main's |\n";
        let list = todo(row, "- One.\n");
        let main = [("notes.md", "Main's note.\n"), ("TODO.md", &list)];
        let rebase = Rebase::new("rebase-conflict", &main);
        rebase.resolve(&[("notes.md", "Both notes.\n"), ("TODO.md", &list)]);
        let (conflict, by_hand, printed) = rebase.facts();
        assert_eq!(conflict, ["TODO.md", "notes.md"], "{printed}");
        assert_eq!(by_hand, ["TODO.md", "notes.md"], "{printed}");
        let shown = printed.split(WHOLE).nth(1).unwrap();
        for line in ["\n-Main's note.\n", "\n-A note.\n", "\n+Both notes.\n"] {
            assert!(shown.contains(line), "{line}: {printed}");
        }
    }

    /// A setting that has git join two sides hides no conflict: neither the
    /// repository's nor the environment's.
    #[test]
    fn the_callers_git_settings_do_not_decide_the_merge() {
        let rebase = Rebase::new("rebase-caller", &[("notes.md", "Main's note.\n")]);
        rebase.resolve(&[("notes.md", "Both notes.\n")]);
        let own = rebase.branch.top.join("attributes");
        write(&own, "notes.md merge=union\n");
        for (key, value) in [
            ("merge.default", "union"),
            ("core.attributesFile", own.to_str().unwrap()),
        ] {
            rebase.branch.git(&["config", key, value]);
            let (conflict, _, printed) = rebase.facts();
            assert_eq!(conflict, ["notes.md"], "{key}: {printed}");
            rebase.branch.git(&["config", "--unset", key]);
            let (_, printed) = rebase.run(&[
                ("GIT_CONFIG_COUNT", "1"),
                ("GIT_CONFIG_KEY_0", key),
                ("GIT_CONFIG_VALUE_0", value),
            ]);
            let told = "rebase: in conflict: notes.md\n";
            assert!(printed.contains(told), "{key}: {printed}");
        }
    }

    /// The self-check rests on this one: whatever the head holds that git's
    /// own merge does not is by hand, with a conflict elsewhere or none, and
    /// no diff setting of the caller's takes it out.
    #[test]
    fn a_change_slipped_into_a_file_git_merged_is_by_hand() {
        let main = [("notes.md", "Main's note.\n"), ("docs/mains.md", "One.\n")];
        let rebase = Rebase::new("rebase-slipped", &main);
        let branch = &rebase.branch;
        let good = ("notes.md", "Both notes.\n");
        // The commit's own file, one that main alone changed, a new one, and
        // white space in one that neither did.
        for (path, text) in [
            ("docs/links.md", "[Ours](tasks/slipped.md)\n"),
            ("docs/mains.md", "Two.\n"),
            ("docs/new.md", "Slipped.\n"),
            ("docs/crl.md", "### CRL-001:  a rule\n"),
        ] {
            rebase.resolve(&[good, (path, text)]);
            let (conflict, by_hand, printed) = rebase.facts();
            assert_eq!(conflict, ["notes.md"], "{printed}");
            assert_eq!(by_hand, [path, "notes.md"], "{printed}");
            let shown = printed.split(WHOLE).nth(1).unwrap();
            assert!(shown.contains(&format!("\n+{text}")), "{path}: {printed}");
        }
        let own = branch.top.join("attributes");
        write(&own, "*.md diff=own\n");
        branch.git(&["config", "core.attributesFile", own.to_str().unwrap()]);
        for (key, value) in [
            ("diff.external", "true"),
            ("diff.own.command", "true"),
            ("diff.own.textconv", "true"),
            ("diff.renames", "true"),
            ("color.ui", "always"),
        ] {
            branch.git(&["config", key, value]);
            let (_, by_hand, printed) = rebase.facts();
            assert_eq!(by_hand, ["docs/crl.md", "notes.md"], "{key}: {printed}");
            let line = "\n+### CRL-001:  a rule\n";
            assert!(printed.contains(line), "{key}: {printed}");
            branch.git(&["config", "--unset", key]);
        }
        let (_, printed) = rebase.run(&[("GIT_EXTERNAL_DIFF", "true")]);
        assert!(printed.contains("\n+### CRL-001:  a rule\n"), "{printed}");
        // A file taken out, one moved, and a mode.
        rebase.resolve(&[good]);
        branch.git(&["rm", "-q", "docs/links.md"]);
        branch.git(&["mv", "docs/crl.md", "docs/moved.md"]);
        branch.git(&["update-index", "--chmod=+x", "docs/decisions.md"]);
        branch.git(&["commit", "-q", "--amend", "--no-edit"]);
        let (_, by_hand, printed) = rebase.facts();
        let expected = [
            "docs/crl.md",
            "docs/decisions.md",
            "docs/links.md",
            "docs/moved.md",
            "notes.md",
        ];
        assert_eq!(by_hand, expected, "{printed}");
        assert!(printed.contains("\nnew mode 100755\n"), "{printed}");
        // No conflict at all, in a file that both sides changed.
        let entries = "- One.\n- Two.\n- Three.\n";
        let list = todo(&format!("{CRL_ROW}{TSA_ROW}"), entries);
        let list = list.replace("# Tasks\n", "# Main's tasks\n");
        let rebase = Rebase::new("rebase-slipped-clean", &[("TODO.md", &list)]);
        rebase.resolve(&[]);
        let (_, by_hand, printed) = rebase.facts();
        assert_eq!(by_hand, ["nothing"], "{printed}");
        let slipped = rebase.branch.text("TODO.md");
        rebase.resolve(&[("TODO.md", &slipped.replace("- Two.", "- Slipped."))]);
        let (conflict, by_hand, printed) = rebase.facts();
        assert_eq!(conflict, ["nothing"], "{printed}");
        assert_eq!(by_hand, ["TODO.md"], "{printed}");
        assert!(printed.contains("\n+- Slipped.\n"), "{printed}");
    }

    /// A task renumbered in the rebase: its files, under the old name and the
    /// new one, are among what the session reads, and so is the message.
    #[test]
    fn a_renumbered_tasks_files_are_by_hand() {
        let rebase = Rebase::taken("rebase-renumbered", "A note.\n");
        rebase.renumber(&|| {});
        let (_, by_hand, printed) = rebase.facts();
        for path in [
            "TODO.md",
            "docs/crl-t005-notes.md",
            "docs/crl-t006-notes.md",
            "docs/tasks/crl-t005.md",
            "docs/tasks/crl-t006.md",
        ] {
            assert!(by_hand.iter().any(|hand| hand == path), "{path}: {printed}");
        }
        let message = "rebase: the message changed:\n";
        let lines = "\n< Follow-ups: CRL-T005\n---\n> Follow-ups: CRL-T006\n";
        assert!(printed.contains(message), "{printed}");
        assert!(printed.contains(lines), "{printed}");
    }

    /// The description names a renumbered task by its new number: the old one
    /// stands in a pair alone, of this renumbering or an earlier one.
    #[test]
    fn the_description_of_a_renumbered_task_is_read() {
        let rebase = Rebase::taken("rebase-description", "A note.\n");
        rebase.renumber(&|| {});
        let file = rebase.branch.top.join("description.md");
        let run = |pairs: &str, text: &str| {
            std::fs::write(&file, form("notes.md", text, "")).unwrap();
            rebase.run(&[
                ("PR_CHECK_RENUMBERED", pairs),
                ("PR_CHECK_DESCRIPTION", file.to_str().unwrap()),
            ])
        };
        let because = "the description holds the old number";
        for (text, free) in [
            ("CRL-T006, once CRL-T005=CRL-T006", true),
            ("renumbered, CRL-T004=CRL-T005", true),
            ("CRL-T005", false),
            ("docs/tasks/crl-t005.md", false),
            ("CRL-T0051", true),
        ] {
            if free {
                passes(run(PAIR, text));
            } else {
                fails(run(PAIR, text), because);
            }
        }
        // Each pair is read.
        let other = "CRL-T007=CRL-T008";
        fails(run(&format!("{PAIR} {other}"), "CRL-T005"), because);
        fails(run(&format!("{other} {PAIR}"), "CRL-T005"), because);
        let (code, printed) = rebase.run(&[("PR_CHECK_RENUMBERED", PAIR)]);
        assert_eq!(code, Some(3), "{printed}");
        let unread = "NOT CHECKED: the description";
        assert!(printed.contains(unread), "{printed}");
    }

    /// A pair has the form of one, and its new number is not one that main
    /// took too, whose entry may already have left the task list.
    #[test]
    fn a_wrong_pair_fails() {
        let row = "| `CRL` | `CRL-T007` | CRL-T006 fix: Main's too |\n";
        let list = todo(&format!("{row}{TSA_ROW}"), "- One.\n- Two.\n- Three.\n");
        let rebase = Rebase::taken_by("rebase-pairs", "A note.\n", &list);
        rebase.renumber(&|| {});
        let file = rebase.branch.top.join("description.md");
        std::fs::write(&file, form("notes.md", "One read.", "")).unwrap();
        let run = |pair: &str| {
            rebase.run(&[
                ("PR_CHECK_RENUMBERED", pair),
                ("PR_CHECK_DESCRIPTION", file.to_str().unwrap()),
            ])
        };
        fails(run(PAIR), "CRL-T005=CRL-T006 takes a number that main has");
        passes(run("CRL-T005=CRL-T007"));
        for pair in [
            "CRL-T005",
            "CRL-T005=TSA-T006",
            "crl-t005=crl-t007",
            "CRL-T005=CRL-T007,",
            ".CRL-T005=CRL-T007",
        ] {
            fails(run(pair), "PR_CHECK_RENUMBERED holds");
        }
    }

    /// The commit named is here, and stands on another main than the head: of
    /// the head itself, or of one amended after the rebase, nothing or too
    /// little would be by hand.
    #[test]
    fn the_head_before_the_rebase_is_one() {
        let mut rebase = Rebase::new("rebase-old", &[("moved.md", "moved\n")]);
        rebase.resolve(&[]);
        let before = rebase.old.clone();
        rebase.old = rebase.branch.git(&["rev-parse", "HEAD"]);
        fails(rebase.run(&[]), "already: name the head before the rebase");
        rebase.branch.amend_with("notes.md", "Another.\n");
        fails(rebase.run(&[]), "already: name the head before the rebase");
        rebase.old = "0123456789012345678901234567890123456789".to_owned();
        let because = "PR_CHECK_REBASED_FROM names no commit here";
        fails(rebase.run(&[]), because);
        // The second of two commits: what either changed is compared.
        let branch = &rebase.branch;
        branch.git(&["checkout", "-q", "--detach", &before]);
        branch.file("docs/new.md", "Two.\n");
        branch.git(&["add", "-A"]);
        branch.git(&["commit", "-q", "-m", "a second"]);
        rebase.old = branch.git(&["rev-parse", "HEAD"]);
        branch.git(&["checkout", "-q", "a-task"]);
        let (_, by_hand, printed) = rebase.facts();
        assert_eq!(by_hand, ["docs/new.md", "notes.md"], "{printed}");
    }

    /// Where git or a tool gives no answer to a question of the check, that is
    /// said and is no pass.
    #[test]
    fn a_tool_that_fails_is_no_pass() {
        let rebase = Rebase::taken("rebase-tools", "A note.\n");
        rebase.renumber(&|| {});
        let branch = &rebase.branch;
        let file = branch.top.join("description.md");
        std::fs::write(&file, form("notes.md", "One read.", "")).unwrap();
        let old = &rebase.old;
        let (facts, next, description) = ("the rebase from", "main's next", "the description");
        let markers = "the conflict markers";
        // Each call, by what stands in its arguments, gives no answer. The
        // first stops none.
        let cases = [
            ("git", "no-such-command".to_owned(), ""),
            ("git", format!("'merge-base '*{old}"), facts),
            ("git", "*'merge-tree '*".to_owned(), facts),
            ("git", "'diff-tree '*--name-only*".to_owned(), facts),
            ("git", "'diff-tree '*' -p '*".to_owned(), facts),
            ("git", "*' diff --name-only '*".to_owned(), "the paths in"),
            ("git", format!("'log '*%B' {old}'"), facts),
            ("diff", "*".to_owned(), facts),
            ("git", "*'grep '*' HEAD --'".to_owned(), markers),
            ("git", "'show '*:TODO.md".to_owned(), next),
            ("sed", "'-nE '*'| `CRL`'*".to_owned(), next),
            ("sed", "*'{3}//g'".to_owned(), description),
            ("grep", "'-oiE '*".to_owned(), description),
            ("tr", "'\\n  '".to_owned(), description),
        ];
        for (at, (tool, pattern, unread)) in cases.into_iter().enumerate() {
            let bin = branch.top.join(format!("bin-{at}"));
            let script = format!(
                "#!/bin/sh\ncase \"$*\" in {pattern}) exit 129 ;; esac\n\
                 PATH=\"${{PATH#*:}}\" exec {tool} \"$@\"\n"
            );
            crate::stand_in(&bin.join(tool), &script);
            let path = format!("{}:{}", bin.display(), std::env::var("PATH").unwrap());
            let (code, printed) = rebase.run(&[
                ("PR_CHECK_RENUMBERED", PAIR),
                ("PR_CHECK_DESCRIPTION", file.to_str().unwrap()),
                ("PATH", &path),
            ]);
            if unread.is_empty() {
                passes((code, printed));
            } else {
                assert_eq!(code, Some(3), "{tool} {pattern}: {printed}");
                let said = format!("NOT CHECKED: {unread}");
                assert!(printed.contains(&said), "{tool} {pattern}: {printed}");
            }
        }
    }

    impl Branch {
        /// `scripts/rename-task.sh` with this ID.
        fn rename(&self, id: &str) -> (Option<i32>, String) {
            let mut command = Command::new("bash");
            command
                .arg(root().join("scripts/rename-task.sh"))
                .arg(id)
                .current_dir(&self.work);
            let Output {
                status,
                stdout,
                stderr,
            } = isolate(&mut command).output().expect("bash runs");
            let printed = String::from_utf8_lossy(&stdout) + String::from_utf8_lossy(&stderr);
            (status.code(), printed.into_owned())
        }

        /// The commit, under this subject.
        fn commit_amended(&self, subject: &str) {
            self.git(&["commit", "-q", "--amend", "-m", subject]);
        }

        fn text(&self, path: &str) -> String {
            std::fs::read_to_string(self.work.join(path)).unwrap()
        }
    }

    /// BUILD-T034: the script renames the new task before the rebase, which
    /// then has no conflict but the task list's, and the commit holds no old
    /// number. Main's task stays main's.
    #[test]
    fn a_task_the_script_renames_leaves_no_old_number() {
        let rebase = Rebase::taken("rename", "CRL-T005, crl-t005 and CRL-T0051.\n");
        let branch = &rebase.branch;
        branch.git(&["checkout", "-q", "-B", "a-task", &rebase.old]);
        std::fs::write(branch.work.join("untracked.md"), "CRL-T005\n").unwrap();
        let (code, printed) = branch.rename("CRL-T005");
        assert_eq!(code, Some(0), "{printed}");
        let check = format!(
            "\nPR_CHECK_REBASED_FROM=<the head last pushed> \
             PR_CHECK_RENUMBERED=\"{PAIR}\" make pr-check\n"
        );
        assert!(printed.contains(&check), "{printed}");
        let row = "| `CRL` | `CRL-T007` | CRL-T006 fix: Ours |\n";
        assert!(printed.contains(row), "{printed}");
        assert_eq!(branch.git(&["status", "--porcelain", "-uno"]), "");
        assert_eq!(branch.git(&["rev-list", "--count", "main..HEAD"]), "1");
        assert_eq!(branch.text("untracked.md"), "CRL-T005\n");
        std::fs::remove_file(branch.work.join("untracked.md")).unwrap();
        assert_eq!(
            branch.git(&["log", "-1", "--format=%B"]),
            Rebase::message("CRL-T006").trim()
        );
        let raw = branch.git(&["cat-file", "commit", "HEAD"]);
        let kept = branch.git_in(&branch.work, &["cat-file", "commit", &rebase.old]);
        assert_eq!(raw.len(), kept.len(), "one ID is as long as the other");
        assert_eq!(
            branch.text("notes.md"),
            "CRL-T006, crl-t006 and CRL-T0051.\n"
        );
        let shown = branch.git(&["show", "--format=", "HEAD"]);
        for line in shown.lines().filter(|line| line.starts_with('+')) {
            let line = line.replace("CRL-T0051", "").to_uppercase();
            assert!(!line.contains("CRL-T005"), "{line}");
        }
        for path in ["docs/tasks/crl-t006.md", "docs/crl-t006-notes.md"] {
            branch.git(&["cat-file", "-e", &format!("HEAD:{path}")]);
        }
        let todo = branch.text("TODO.md");
        assert!(todo.contains(row) && todo.contains(TSA_ROW), "{todo}");

        // The rebase, the list of tasks put together by hand.
        let output = isolate(
            Command::new("git")
                .args(["rebase", "-q", "origin/main"])
                .current_dir(&branch.work),
        )
        .output()
        .expect("git runs");
        assert!(!output.status.success(), "the number table is in conflict");
        assert_eq!(
            branch.git(&["diff", "--name-only", "--diff-filter=U"]),
            "TODO.md"
        );
        branch.file("TODO.md", &todo);
        rebase.entries(&format!(
            "{MAINS_TASK}- [ ] **CRL-T006** fix: Ours, in docs/tasks/crl-t006.md,\n  \
             which goes on.\n"
        ));
        branch.git(&["add", "-A"]);
        branch.git(&["-c", "core.editor=true", "rebase", "--continue"]);
        assert_eq!(branch.text("docs/tasks/crl-t005.md"), "# CRL-T005 Main's\n");
        let shown = branch.git(&["show", "--format=", "HEAD"]);
        for line in shown.lines().filter(|line| line.starts_with('+')) {
            let line = line.replace("CRL-T0051", "").to_uppercase();
            assert!(!line.contains("CRL-T005"), "{line}");
        }
    }

    /// Of two new tasks, the first goes past the second, and its row takes the
    /// title from its entry. Then the second one is the one main has.
    #[test]
    fn the_script_gives_the_next_number_neither_side_has() {
        let mut rebase = Rebase::taken("rename-two", "A note.\n");
        // A link the commit adds is not written through.
        let beside = rebase.branch.top.join("beside.md");
        std::fs::write(&beside, "CRL-T005\n").unwrap();
        std::os::unix::fs::symlink(&beside, rebase.branch.work.join("docs/link.md")).unwrap();
        let list = |next: &str, last: &str, first: &str| {
            todo(
                &format!("| `CRL` | `{next}` | {last} |\n{TSA_ROW}"),
                &format!(
                    "| `CRL` | another table |\n- [ ] **{first}** fix: Ours, whose title\n  wraps. It goes on.\n- [ ] **CRL-T006** docs: Second (owner decision).\n"
                ),
            )
        };
        rebase.amend_old(
            "TODO.md",
            &list("CRL-T007", "CRL-T006 docs: Second", "CRL-T005"),
        );
        let branch = &rebase.branch;
        let (code, printed) = branch.rename("CRL-T005");
        assert_eq!(code, Some(0), "{printed}");
        assert_eq!(
            branch.text("TODO.md"),
            list(
                "CRL-T008",
                "CRL-T007 fix: Ours, whose title wraps",
                "CRL-T007"
            )
        );
        assert_eq!(std::fs::read_to_string(&beside).unwrap(), "CRL-T005\n");
        assert!(branch.work.join("docs/link.md").is_symlink());
        // Main has not taken the second.
        let (code, printed) = branch.rename("CRL-T006");
        assert_eq!(code, Some(1), "{printed}");
        assert!(printed.contains("main has not taken CRL-T006"), "{printed}");
        // Main went further than the branch.
        branch.git(&["branch", "-q", "-f", "main", "origin/main"]);
        let row = "| `CRL` | `CRL-T009` | CRL-T008 fix: Main's |\n";
        branch.main_moves("TODO.md", &todo(&format!("{row}{TSA_ROW}"), ""));
        let (code, printed) = branch.rename("CRL-T006");
        assert_eq!(code, Some(0), "{printed}");
        assert!(
            branch
                .text("TODO.md")
                .contains("| `CRL` | `CRL-T010` | CRL-T009 docs: Second |\n"),
            "{}",
            branch.text("TODO.md")
        );
    }

    /// A task with no entry, whose row a follow-up took: its title is the
    /// subject's, and a subject of another task gives none.
    #[test]
    fn the_script_reads_the_title_of_a_task_with_no_entry_from_the_subject() {
        let mut rebase = Rebase::taken("rename-no-entry", "A note.\n");
        let list = |next: &str, last: &str| {
            todo(
                &format!("| `CRL` | `{next}` | {last} |\n{TSA_ROW}"),
                "- [ ] **CRL-T006** docs: Second.\n",
            )
        };
        rebase.amend_old("TODO.md", &list("CRL-T007", "CRL-T006 docs: Second"));
        let branch = &rebase.branch;
        branch.commit_amended("fix(crl): CRL-T004 read one list");
        let (code, printed) = branch.rename("CRL-T005");
        assert_eq!(code, Some(1), "{printed}");
        assert!(
            printed.contains("no row, entry or subject gives CRL-T005"),
            "{printed}"
        );
        branch.commit_amended("fix(crl): CRL-T005 read one list");
        let (code, printed) = branch.rename("CRL-T005");
        assert_eq!(code, Some(0), "{printed}");
        assert_eq!(
            branch.text("TODO.md"),
            list("CRL-T008", "CRL-T007 fix: read one list")
        );
    }

    /// What the script refuses, and then nothing is changed.
    #[test]
    fn the_script_changes_nothing_where_the_id_may_be_mains() {
        let rebase = Rebase::taken("rename-refused", "A note.\n");
        let branch = &rebase.branch;
        let refuses = |id: &str, says: &str| {
            let before = branch.git(&["rev-parse", "HEAD"]);
            let status = branch.git(&["status", "--porcelain"]);
            let (code, printed) = branch.rename(id);
            assert_eq!(code, Some(1), "{printed}");
            assert!(printed.contains(says), "{says}: {printed}");
            assert_eq!(branch.git(&["rev-parse", "HEAD"]), before);
            assert_eq!(branch.git(&["status", "--porcelain"]), status);
        };
        refuses("crl-t005", "Usage");
        refuses("CRL-T0051", "Usage");
        // A task main had, a number the branch has not taken, no such row.
        refuses("CRL-T004", "main had CRL-T004 before this commit");
        refuses("CRL-T006", "the commit takes no number CRL-T006");
        refuses("P7S-T001", "no row for P7S");
        branch.file("notes.md", "Changed.\n");
        refuses("CRL-T005", "uncommitted changes");
        branch.git(&["checkout", "-q", "notes.md"]);
        branch.file("docs/tasks/crl-t006.md", "Untracked.\n");
        refuses("CRL-T005", "docs/tasks/crl-t006.md is there");
        std::fs::remove_file(branch.work.join("docs/tasks/crl-t006.md")).unwrap();
        branch.git(&["commit", "-q", "--allow-empty", "-m", "a second"]);
        refuses("CRL-T005", "2 commits");
        branch.git(&["reset", "-q", "--hard", "HEAD~1"]);
        // An amend that fails is said, with the way back.
        let hook = branch.work.join(".git/hooks/pre-commit");
        crate::stand_in(&hook, "#!/bin/sh\nexit 1\n");
        let (code, printed) = branch.rename("CRL-T005");
        assert_eq!(code, Some(1), "{printed}");
        assert!(printed.contains("git reset --hard"), "{printed}");
        branch.git(&["reset", "-q", "--hard"]);
        std::fs::remove_file(&hook).unwrap();
        // After the rebase the ID names main's task too.
        rebase.resolve(&[("TODO.md", &branch.text("TODO.md"))]);
        refuses("CRL-T005", "main had CRL-T005 before this commit");
        branch.git(&["remote", "set-url", "origin", "../gone.git"]);
        refuses("CRL-T005", "main was not fetched");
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
