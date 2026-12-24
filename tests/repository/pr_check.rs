//! BUILD-T033: `scripts/pr-check.sh` (`make pr-check`) fails a branch for
//! each thing it checks, and passes one that breaks none. Each test builds a
//! repository of its own, with a bare `origin`, and stands a script in for
//! `gh`. DOC-T040 added the risk class and the report CI makes.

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

/// DOC-T040: CI makes the report of a pull request's head itself, against
/// the pull request's base, and ends it with the line up to which the
/// command of the pr-maintenance skill reads the job's log. It has no run
/// on main, where the wait for a merge commit's checks would read one.
#[test]
fn the_workflow_makes_the_report_the_command_reads() {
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
    let commands = read(".claude/skills/pr-maintenance/commands.md");
    for needed in [
        r#"select(.name == "Verdict report")"#,
        "sed -E 's/^[0-9-]+T[0-9:.]+Z //'",
        "awk '/^base: merge-base of / { on = 1 }",
        "/^verdict report: end$/ { printf \"%s\", text; ended = 1; exit }",
        "END { exit !ended }",
    ] {
        assert!(commands.contains(needed), "the commands lack {needed:?}");
    }
}

#[cfg(unix)]
mod on_a_branch {
    use std::{
        os::unix::fs::PermissionsExt,
        path::PathBuf,
        process::{Command, Output},
    };

    use super::{Path, read, root};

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

    /// A task document whose scope gives this `risk`, or none. The block
    /// above the scope's and the line under it are not the scope's.
    fn scope_document(risk: Option<&str>) -> String {
        let risk = risk.map_or_else(String::new, |risk| format!("risk: \"{risk}\"\n"));
        format!(
            "# CRL-T001\n\n## An example\n\n```yaml\nrisk: \"low: another block\"\n```\n\n\
             ## Task scope\n\n```yaml\noutcome: One read.\n{risk}\
             milestone: none\n```\n\nrisk: \"low: a line outside the block\"\n"
        )
    }

    /// A description that holds a finished task's whole scope, of this class.
    fn scope_description(class: &str) -> String {
        format!(
            "## Outcome\nOne read.\n\n## Task scope\n\n```yaml\noutcome: One read.\n\
             changelog: none\nchanges: [\"the read\"]\nmust_not_change: [any verdict]\n\
             entries_read: []\nentries_changed: []\ncases: []\ndone_when: [it reads once]\n\
             ask_first: none\ndepends_on: []\ntouches: []\nreview: \"sonnet: a note\"\n\
             risk: \"{class}: a note\"\nmilestone: none\nchecked_against: 0123abc 2026-01-01\n\
             ```\n\nScope checked on 2026-01-01.\n"
        )
    }

    impl Branch {
        /// The commit changes product code, so it is high risk.
        fn new(name: &str) -> Self {
            let branch = Branch::based(name);
            branch.file("engine/src/lib.rs", "fn a_test_in_the_tree() { }\n");
            branch.file("docs/tasks/crl-t001.md", &scope_document(None));
            branch.git(&["add", "-A"]);
            branch.commit_message(&format!("{SUBJECT}\n\nOne read, not two.\n"));
            branch
        }

        /// The commit changes documents alone: a note, and its task's
        /// document, whose scope gives this `risk`.
        fn of_documents(name: &str, risk: Option<&str>) -> Self {
            Branch::of_documents_on(Branch::based(name), risk)
        }

        fn of_documents_on(branch: Branch, risk: Option<&str>) -> Self {
            branch.file("notes.md", "A note.\n");
            branch.file("docs/tasks/crl-t001.md", &scope_document(risk));
            branch.git(&["add", "-A"]);
            branch.commit_message(&format!("{SUBJECT}\n\nOne read, not two.\n"));
            branch
        }

        /// The commit that finishes the task: its document is deleted, and
        /// its message ends with these lines.
        fn finishing(name: &str, lines: &str) -> Self {
            let branch = Branch::of_documents(name, None);
            branch.amend_without("docs/tasks/crl-t001.md");
            branch.commit_message(&format!("{SUBJECT}\n\nOne read, not two.\n{lines}"));
            branch
        }

        /// A commit with this message that deletes these documents, which
        /// main holds with these texts. It changes nothing else.
        fn deleting(name: &str, documents: &[(&str, &String)], message: &str) -> Self {
            let branch = Branch::based(name);
            branch.git(&["checkout", "-q", "main"]);
            for (document, text) in documents {
                branch.file(document, text);
            }
            branch.git(&["add", "-A"]);
            branch.git(&["commit", "-q", "-m", "a document"]);
            branch.git(&["push", "-q", "origin", "main"]);
            branch.git(&["checkout", "-q", "-B", "a-task"]);
            for (document, _) in documents {
                branch.git(&["rm", "-q", "--", document]);
            }
            branch.commit_message(message);
            branch
        }

        /// A repository with `main` pushed and the task's branch checked
        /// out, nothing committed on it yet.
        fn based(name: &str) -> Self {
            Branch::based_with(
                name,
                "| Prefix | Index | Covers |\n|---|---|---|\n\
                 | `CRL-` | [crl.md](crl.md) | Revocation |\n\
                 | `APPX-` | [appx-decisions.md](appx-decisions.md) (skeleton) | Packages |\n",
            )
        }

        /// The same, main holding this text as `docs/decisions.md`.
        fn based_with(name: &str, decisions: &str) -> Self {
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
                "# a comment\nscopes:\n  crl:\n    kind: decision\n  tsa:\n    kind: decision\n  p7s:\n    kind: format\n",
            );
            branch.file("engine/src/lib.rs", "fn a_test_in_the_tree() {}\n");
            branch.file("notes.md", "`a_name_only_documents_write`\n");
            branch.file("docs/decisions.md", decisions);
            branch.file("docs/crl.md", "### CRL-001: a rule\n");
            std::os::unix::fs::symlink("crl.md", branch.work.join("docs/a-link.md")).unwrap();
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

        /// The branch's commit, amended to leave this file as main has it.
        fn amend_without(&self, path: &str) {
            let base = self.git(&["merge-base", "origin/main", "HEAD"]);
            if self
                .git(&["ls-tree", "--name-only", &base, "--", path])
                .is_empty()
            {
                self.git(&["rm", "-q", "-f", "--", path]);
            } else {
                self.git(&["checkout", "-q", &base, "--", path]);
            }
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
                write(&path, gh);
            }
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
            let mut command = Command::new("bash");
            command
                .arg(root().join("scripts/pr-check.sh"))
                .env("PR_CHECK_ROOT", &self.work)
                .env("PR_CHECK_GH", &path)
                // This program, so that no test of it builds another.
                .env("PR_CHECK_SCOPE", std::env::current_exe().unwrap())
                .env_remove("PR_CHECK_DESCRIPTION")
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

    /// A high-risk commit is rebased: this one changes product code.
    #[test]
    fn a_branch_main_has_moved_past_fails() {
        let branch = Branch::new("behind");
        branch.main_moves("moved.md", "moved\n");
        let (code, printed) = branch.check();
        assert!(
            printed.contains("risk class: high (it changes engine/src/lib.rs)"),
            "{printed}"
        );
        fails(
            (code, printed),
            "main has moved: origin/main is no ancestor",
        );
    }

    /// DOC-T040: a commit whose scope says low is not rebased while git
    /// merges it with main. One whose scope says high, or gives no class,
    /// is high.
    #[test]
    fn a_low_risk_commit_main_has_moved_past_passes() {
        let branch = Branch::of_documents("behind-low", Some("low: a note"));
        // Main moves in product code: what it changed is not the commit's.
        branch.main_moves("engine/src/moved.rs", "fn moved() {}\n");
        let (code, printed) = branch.check();
        assert!(printed.contains("risk class: low"), "{printed}");
        assert!(printed.contains("main has moved; a low-risk"), "{printed}");
        passes((code, printed));
        for risk in [Some("high: a rule"), Some("lower: a note"), None] {
            branch.amend_with("docs/tasks/crl-t001.md", &scope_document(risk));
            let (code, printed) = branch.check();
            assert!(printed.contains("risk class: high"), "{printed}");
            fails(
                (code, printed),
                "main has moved: origin/main is no ancestor",
            );
        }
        // The scope is the head's: one not committed says nothing.
        branch.file(
            "docs/tasks/crl-t001.md",
            &scope_document(Some("low: a note")),
        );
        fails(branch.check(), "main has moved: origin/main is no ancestor");
    }

    /// The commit that finishes a task deletes its document (AGENTS.md, "Task
    /// tracking"): its message gives the risk class, which the scope in the
    /// description must give too.
    #[test]
    fn the_class_of_a_deleted_document_is_the_messages() {
        let (low, high) = (scope_description("low"), scope_description("high"));
        let branch = Branch::finishing("finished-low", "\nRisk: low\n");
        branch.main_moves("moved.md", "moved\n");
        let (code, printed) = branch.check_pull(SUBJECT, &low);
        assert!(
            printed.contains("risk class: low (its message"),
            "{printed}"
        );
        passes((code, printed));
        fails(
            branch.check_pull(SUBJECT, &high),
            "says `Risk: low` and the scope in the description says high",
        );
        let branch = Branch::finishing("finished-high", "\nRisk: high\n");
        passes(branch.check_pull(SUBJECT, &high));
        let (code, printed) = branch.check_pull(SUBJECT, &low);
        assert!(printed.contains("risk class: high"), "{printed}");
        fails((code, printed), "says `Risk: high` and the scope");
        // The attribution lines may follow, and nothing else.
        let attribution = "\nCo-Authored-By: a <a@example.invalid>\nA-Session: b\n";
        let branch = Branch::finishing("finished-place", &format!("\nRisk: low\n{attribution}"));
        passes(branch.check_pull(SUBJECT, &low));
        // No line, two, one that names no class and one in the body's text:
        // high, and a failure.
        for lines in [
            "",
            "\nRisk: low\nRisk: low\n",
            "\nRisk: lower\n",
            "\nRisk: low\nis what the rule says.\n",
        ] {
            let branch = Branch::finishing("finished-none", lines);
            let (code, printed) = branch.check_pull(SUBJECT, &low);
            assert!(printed.contains("risk class: high"), "{lines}: {printed}");
            fails((code, printed), "the message has no one line");
        }
        // A path that is high fails it, and the failure names the message.
        let branch = Branch::finishing("finished-path", "\nRisk: low\n");
        branch.amend_with("scripts/a.sh", "true\n");
        fails(
            branch.check_pull(SUBJECT, &low),
            "the message says `Risk: low`, and the commit changes scripts/a.sh, which",
        );
        // A document the head holds decides, whatever the message says.
        let branch = Branch::of_documents("held-high", Some("high: a rule"));
        branch.commit_message(&format!("{SUBJECT}\n\nRisk: low\n"));
        let (_, printed) = branch.check_pull(SUBJECT, &low);
        assert!(printed.contains("risk class: high"), "{printed}");
    }

    /// A document main holds keeps the class of its scope there when the
    /// commit deletes it, the subject's task's or another's, and that class is
    /// high when the scope gives none: a message that says low fails.
    #[test]
    fn a_deleted_document_keeps_the_class_main_gave_it() {
        let message = |class: &str| format!("{SUBJECT}\n\nOne read, not two.\n\nRisk: {class}\n");
        let of = |risk| scope_document(risk);
        let (own, others) = ("docs/tasks/crl-t001.md", "docs/tasks/crl-t005.md");
        let says_low = of(Some("low: a note"));
        let says_high = of(Some("high: a rule"));
        let crlf = says_high.replace('\n', "\r\n");
        let nbsp = says_high.replace("## Task scope", "## Task scope\u{a0}");
        let no_scope = "# An open task\n".to_owned();
        for (documents, high) in [
            (vec![(own, &says_low)], None),
            (vec![(own, &no_scope)], None),
            (vec![(others, &says_low)], None),
            (vec![(others, &no_scope)], None),
            (vec![(own, &says_high)], Some((own, "high"))),
            (vec![(own, &crlf)], Some((own, "high"))),
            // A heading the script does not read as the scope's.
            (
                vec![(own, &nbsp)],
                Some((own, "high, as it gives no class")),
            ),
            (
                vec![(own, &of(None))],
                Some((own, "high, as it gives no class")),
            ),
            (vec![(others, &says_high)], Some((others, "high"))),
            (
                vec![(others, &of(None))],
                Some((others, "high, as it gives no class")),
            ),
            // Each document it deletes counts, not the first alone.
            (
                vec![(own, &says_low), (others, &says_high)],
                Some((others, "high")),
            ),
        ] {
            let branch = Branch::deleting("deleted", &documents, &message("low"));
            let (code, printed) = branch.check_pull(SUBJECT, &scope_description("low"));
            let Some((document, class)) = high else {
                assert!(
                    printed.contains("risk class: low (its message"),
                    "{printed}"
                );
                passes((code, printed));
                continue;
            };
            let why =
                format!("risk class: high (the scope of {document}, which it deletes, is {class})");
            assert!(printed.contains(&why), "{printed}");
            fails(
                (code, printed),
                &format!(
                    "the message says `Risk: low`, and the commit deletes {document}, whose scope on main is {class}, which"
                ),
            );
            branch.commit_message(&message("high"));
            let (code, printed) = branch.check_pull(SUBJECT, &scope_description("high"));
            assert!(printed.contains(&why), "{printed}");
            passes((code, printed));
        }
        // A commit of no task says no class: it is high and nothing fails.
        let branch = Branch::deleting("deleted", &[(others, &says_high)], "docs: drop a note\n");
        let (code, printed) = branch.check();
        assert!(printed.contains("risk class: high (the scope"), "{printed}");
        passes((code, printed));
    }

    /// A file named like a line of git's list of changes hides no deletion.
    #[test]
    fn a_file_named_like_a_line_of_the_list_hides_no_deletion() {
        let high = scope_document(Some("high: a rule"));
        let message = format!("{SUBJECT}\n\nOne read, not two.\n\nRisk: low\n");
        let document = "docs/tasks/crl-t001.md";
        let branch = Branch::deleting("named", &[(document, &high)], &message);
        // git lists it right before the document.
        branch.amend_with("docs/tasks/a\n:100644 000000 abc 000 D", "x\n");
        fails(
            branch.check_pull(SUBJECT, &scope_description("low")),
            &format!("the commit deletes {document}, whose scope on main is high"),
        );
    }

    /// Where the deleted document cannot be read, or a tool that decides the
    /// class fails, the commit is high and the check is no pass.
    #[test]
    fn a_class_that_cannot_be_read_is_high_and_no_pass() {
        let low = scope_document(Some("low: a note"));
        let message = format!("{SUBJECT}\n\nOne read, not two.\n\nRisk: low\n");
        let document = "docs/tasks/crl-t001.md";
        let branch = Branch::deleting("unread-class", &[(document, &low)], &message);
        let description = scope_description("low");
        passes(branch.check_pull(SUBJECT, &description));
        let no_task = "docs: drop a note";
        let no_pass = |title: &str, variables: &[(&str, &Path)], says: &str| {
            let (code, printed) = branch.check_pull_with(title, &description, variables);
            assert_eq!(code, Some(3), "{says}: {printed}");
            assert!(printed.contains("risk class: high ("), "{printed}");
            assert!(printed.contains(says), "{says}: {printed}");
        };
        for (at, (title, tool, pattern, says)) in [
            (
                no_task,
                "grep",
                "*decision-claims*",
                "changes a decision index",
            ),
            (SUBJECT, "git", "*diff-filter=D*", "could not be listed"),
            (SUBJECT, "grep", "-vE*'[A-Z]$'", "could not be listed"),
            (SUBJECT, "grep", "*engine/src*", "could not be listed"),
            (
                SUBJECT,
                "grep",
                "*task*scope",
                "could not be read as it was",
            ),
        ]
        .into_iter()
        .enumerate()
        {
            let bin = branch.top.join(format!("bin-{at}"));
            let script = format!(
                "#!/bin/sh\ncase \"$*\" in {pattern}) exit 2 ;; esac\n\
                 PATH=\"${{PATH#*:}}\" exec {tool} \"$@\"\n"
            );
            write(&bin.join(tool), &script);
            let mode = std::fs::Permissions::from_mode(0o755);
            std::fs::set_permissions(bin.join(tool), mode).unwrap();
            let path = format!("{}:{}", bin.display(), std::env::var("PATH").unwrap());
            branch.commit_message(&message.replace(SUBJECT, title));
            no_pass(title, &[("PATH", Path::new(&path))], says);
        }
        // The document's blob, taken out of the repository.
        let blob = branch.git(&["rev-parse", &format!("origin/main:{document}")]);
        let (directory, file) = blob.split_at(2);
        let objects = branch.work.join(".git/objects");
        std::fs::remove_file(objects.join(directory).join(file)).unwrap();
        no_pass(SUBJECT, &[], "could not be read as it was");
    }

    /// Another task's document that main has claimed or not answered, or
    /// whose scope there cannot be read, goes only when the description holds
    /// that task's whole scope.
    #[test]
    fn an_unfinished_scope_of_another_task_is_in_the_description() {
        let own = scope_description("low");
        let others = |class: &str| {
            let scope = scope_description(class);
            let (_, block) = scope.split_once("## Task scope\n").unwrap();
            format!("{own}\n## Task scope: CRL-T005\n{block}")
        };
        let message = format!("{SUBJECT}\n\nOne read, not two.\n\nRisk: low\n");
        // YAML folds a string at any of its blanks. The document before it,
        // which needs no block, does not hide it.
        let first = scope_document(Some("low: a note"));
        for line in [
            "claimed: 2026-01-01",
            "ask_first: \"not answered: which\"",
            "ask_first: >-\n  not answered:\n  which",
            "ask_first: >-\n  not\n  answered: which",
            "ask_first: \"not\n  answered: which\"",
        ] {
            let text = format!(
                "# CRL-T005\n\n## Task scope\n\n```yaml\n{line}\nrisk: \"low: a note\"\n```\n"
            );
            let documents = [
                ("docs/tasks/crl-t004.md", &first),
                ("docs/tasks/crl-t005.md", &text),
            ];
            let branch = Branch::deleting("other", &documents, &message);
            passes(branch.check_pull(SUBJECT, &others("low")));
            fails(
                branch.check_pull(SUBJECT, &own),
                "the description: CRL-T005: there is no \"## Task scope: CRL-T005\"",
            );
            fails(
                branch.check_pull(SUBJECT, &others("high")),
                "the scope of CRL-T005 in the description says high",
            );
            let (code, printed) =
                branch.check_pull(SUBJECT, &others("low").replace("ask_first: none", line));
            assert_eq!(code, Some(1), "{printed}");
            assert!(
                printed.contains("FAIL: the description: CRL-T005: a finished"),
                "{printed}"
            );
            let (code, printed) = branch.check();
            assert_eq!(code, Some(3), "{printed}");
            assert!(printed.contains("the scope of CRL-T005: "), "{printed}");
        }
        // A no-break space after the heading: a scope that is not read, so
        // the commit is high too.
        let unread = first.replace("## Task scope", "## Task scope\u{a0}");
        let documents = [
            ("docs/tasks/crl-t004.md", &first),
            ("docs/tasks/crl-t005.md", &unread),
        ];
        let message = message.replace("Risk: low", "Risk: high");
        let branch = Branch::deleting("other", &documents, &message);
        let own = scope_description("high");
        fails(
            branch.check_pull(SUBJECT, &own),
            "there is no \"## Task scope: CRL-T005\" (the scope of docs/tasks/crl-t005.md on main could not be read)",
        );
        let both = others("low").replacen("risk: \"low", "risk: \"high", 1);
        passes(branch.check_pull(SUBJECT, &both));
    }

    /// The scope a description holds for a deleted document is held to the
    /// rules for a finished task's document (`harness.rs`).
    #[test]
    fn the_scope_of_a_deleted_document_is_checked_in_the_description() {
        let branch = Branch::finishing("finished-scope", "\nRisk: low\n");
        let good = scope_description("low");
        passes(branch.check_pull(SUBJECT, &good));
        for (from, to, says) in [
            ("ask_first: none\n", "", "has no `ask_first`"),
            (
                "ask_first: none\n",
                "ask_first: \"not answered: which\"\n",
                "is still \"not answered\"",
            ),
            (
                "ask_first: none\n",
                "ask_first: none\nclaimed: 2026-01-01\n",
                "still says `claimed`",
            ),
            ("```yaml", "```", "is not followed by a ```yaml block"),
            (
                "## Task scope",
                "### Task scope",
                "\"### Task scope\" is not",
            ),
            (
                "## Task scope",
                "## Task scope: it",
                "\"## Task scope: it\" is not",
            ),
        ] {
            assert!(good.contains(from), "{from}");
            let (code, printed) = branch.check_pull(SUBJECT, &good.replacen(from, to, 1));
            assert_eq!(code, Some(1), "{printed}");
            assert!(
                printed
                    .lines()
                    .any(|line| line.starts_with("FAIL: the description: CRL-T001: ")
                        && line.contains(says)),
                "{says}: {printed}"
            );
        }
        let (code, printed) = branch.check_pull(SUBJECT, "## Outcome\nOne read.\n");
        assert_eq!(code, Some(1), "{printed}");
        assert!(
            printed.contains("there is no \"## Task scope\""),
            "{printed}"
        );
        // Neither no description nor a check that does not run is a pass.
        let (code, printed) = branch.check();
        assert_eq!(code, Some(3), "{printed}");
        assert!(printed.contains("no description to read"), "{printed}");
        let nothing = Path::new("true");
        let (code, printed) =
            branch.check_pull_with(SUBJECT, &good, &[("PR_CHECK_SCOPE", nothing)]);
        assert_eq!(code, Some(3), "{printed}");
        assert!(printed.contains("did not run"), "{printed}");
    }

    /// A branch that shares no commit with main has no commit to compare
    /// with: it is high, and main is not its ancestor.
    #[test]
    fn a_branch_that_shares_no_commit_with_main_fails() {
        let branch = Branch::of_documents("orphan", Some("low: a note"));
        branch.git(&["checkout", "-q", "--orphan", "another-history"]);
        branch.git(&["commit", "-q", "-m", SUBJECT]);
        let (code, printed) = branch.check();
        assert!(
            printed.contains("risk class: high (it shares no commit"),
            "{printed}"
        );
        fails(
            (code, printed),
            "main has moved: origin/main is no ancestor",
        );
    }

    #[test]
    fn a_low_risk_commit_that_conflicts_with_main_fails() {
        let branch = Branch::of_documents("conflict", Some("low: a note"));
        branch.main_moves("notes.md", "Another note.\n");
        fails(branch.check(), "git does not merge the commit with it");
    }

    /// A commit of no task has no scope: it is low unless it changes a
    /// decision index, the claims file or a path that is high for every
    /// commit.
    #[test]
    fn a_commit_of_no_task_is_low_unless_it_changes_an_index() {
        let branch = Branch::of_documents("no-task", None);
        branch.commit_message("docs: add a note\n");
        branch.main_moves("engine/src/moved.rs", "fn moved() {}\n");
        let (code, printed) = branch.check();
        assert!(printed.contains("risk class: low"), "{printed}");
        passes((code, printed));
        for path in [
            "docs/crl.md",
            "docs/appx-decisions.md",
            "tests/decision-claims.json",
            "scripts/a.sh",
        ] {
            branch.amend_with(path, "x\n");
            let (code, printed) = branch.check();
            assert!(
                printed.contains(&format!("changes {path})")),
                "{path}: {printed}"
            );
            fails(
                (code, printed),
                "main has moved: origin/main is no ancestor",
            );
            branch.amend_without(path);
        }
        // An index taken away with its row was one before the commit.
        branch.git(&["rm", "-q", "docs/crl.md"]);
        branch.amend_with("docs/decisions.md", "| Prefix | Index | Covers |\n");
        let (code, printed) = branch.check();
        assert!(printed.contains("changes docs/crl.md)"), "{printed}");
        fails(
            (code, printed),
            "main has moved: origin/main is no ancestor",
        );
        branch.amend_without("docs/crl.md");
        branch.amend_without("docs/decisions.md");
        // So is one the commit adds with its row.
        let table = std::fs::read_to_string(branch.work.join("docs/decisions.md")).unwrap();
        branch.file("docs/new-decisions.md", "### NEW-001: a rule\n");
        branch.amend_with(
            "docs/decisions.md",
            &format!("{table}| `NEW-` | [new-decisions.md](new-decisions.md) | New |\n"),
        );
        let (code, printed) = branch.check();
        assert!(
            printed.contains("changes docs/new-decisions.md)"),
            "{printed}"
        );
        fails(
            (code, printed),
            "main has moved: origin/main is no ancestor",
        );
        branch.amend_without("docs/new-decisions.md");
        branch.amend_without("docs/decisions.md");
        // A document that is no index.
        branch.amend_with("docs/crl-retrieval.md", "x\n");
        passes(branch.check());
    }

    /// Where no index is listed, before the commit or by it, nothing says
    /// the commit changes none.
    #[test]
    fn a_commit_of_no_task_is_high_where_no_index_is_listed() {
        let branch = Branch::of_documents_on(
            Branch::based_with("no-list", "A table the check cannot read.\n"),
            None,
        );
        branch.commit_message("docs: add a note\n");
        branch.main_moves("moved.md", "moved\n");
        let (code, printed) = branch.check();
        assert!(printed.contains("lists no index)"), "{printed}");
        fails(
            (code, printed),
            "main has moved: origin/main is no ancestor",
        );
    }

    /// Each path that makes a commit high by itself, under a scope that
    /// says low: what the verdict report is made from, as its script lists
    /// it, AGENTS.md, a skill and each kind of checking script.
    #[test]
    fn a_scope_that_says_low_fails_over_a_path_that_is_high() {
        let branch = Branch::of_documents("floor", Some("low: a note"));
        let (code, printed) = branch.check();
        assert!(printed.contains("risk class: low"), "{printed}");
        passes((code, printed));
        let script = super::read("scripts/verdict-inputs.sh");
        let listed = script.split_once("paths=(").expect("the list").1;
        let listed = listed.split_once(')').expect("its end").0;
        let mut paths: Vec<String> = listed
            .split_whitespace()
            .map(|path| {
                let file = path.rsplit('/').next().unwrap();
                if file.contains('.') {
                    path.to_owned()
                } else {
                    format!("{path}/a.rs")
                }
            })
            .collect();
        assert!(
            paths.len() >= 10 && paths.contains(&"tests/cases.json".to_owned()),
            "the scan finds the inputs: {paths:?}"
        );
        paths.extend(
            [
                "engine/src/tests.rs",
                "src/cli/tests/a.rs",
                "AGENTS.md",
                "engine/AGENTS.md",
                "CLAUDE.md",
                "CLAUDE.local.md",
                "docs/CLAUDE.md",
                "docs/CLAUDE.local.md",
                "docs/.claude/a.md",
                "engine/.claude/skills/a-skill/SKILL.md",
                ".claude/skills/a-skill/SKILL.md",
                ".claude/settings.json",
                ".claude/hooks/a.sh",
                "scripts/a.sh",
                "tests/repository/a.rs",
                "tests/repository.rs",
                "tests/manifest.rs",
                "Makefile",
                "GNUmakefile",
                "makefile",
                ".github/workflows/a.yml",
                ".github/actions/an-action/action.yml",
                ".github/dependabot.yml",
                ".cargo/config.toml",
                "build.rs",
                "engine/build.rs",
                "rust-toolchain.toml",
                "rust-toolchain",
                "fuzz-like/rust-toolchain.toml",
                "clippy.toml",
                ".clippy.toml",
                "engine/clippy.toml",
                "rustfmt.toml",
                ".rustfmt.toml",
                "tests/rustfmt.toml",
                "fuzz/check.sh",
                "fuzz/targets.txt",
                "limbo/run.sh",
                "limbo/src/a.rs",
                "pkits/triaged.txt",
                // A name outside ASCII, which git quotes unless asked not to.
                "tests/fixtures/\u{e9}.ps1",
                "engine/src/\u{fc}.rs",
            ]
            .map(str::to_owned),
        );
        for path in &paths {
            branch.amend_with(path, "x\n");
            // The paths are the commit's: the working tree has lost the file.
            std::fs::remove_file(branch.work.join(path)).unwrap();
            let (code, printed) = branch.check();
            assert!(
                printed.contains(&format!("the commit changes {path},")),
                "{path}: {printed}"
            );
            fails((code, printed), "which makes it high risk");
            branch.amend_without(path);
        }
        // Tests and documents beside those paths stay low.
        for path in [
            "engine/tests/a.rs",
            "tests/cli/a.rs",
            "docs/src/a.md",
            "docs/Makefile",
            "docs/build.rs.md",
            "docs/rust-toolchain.md",
            "docs/CLAUDE.md.txt",
            "docs/NOT-CLAUDE.md",
            "docs/NOT-AGENTS.md",
            "docs/claude/a.md",
            "docs/a.claude/a.md",
            "docs/.github/a.md",
            "docs/a-clippy.toml",
            "docs/rustfmt.toml.md",
            "docs/fuzz/a.md",
            "docs/crl.md",
        ] {
            branch.amend_with(path, "x\n");
            passes(branch.check());
        }
    }

    /// Where git cannot list the paths a commit changes, no path is known
    /// to be low: the commit is high, whatever its scope says, and the
    /// check is no pass. So for a commit of no task.
    #[test]
    fn a_commit_whose_paths_cannot_be_listed_is_high_and_no_pass() {
        let branch = Branch::of_documents("unlisted", Some("low: a note"));
        for message in [None, Some("docs: add a note\n")] {
            if let Some(message) = message {
                branch.commit_message(message);
            }
            let (code, printed) = branch.check();
            assert!(printed.contains("risk class: low"), "{printed}");
            passes((code, printed));
            // `git diff` fails over an order file that is not there.
            branch.git(&["config", "diff.orderFile", "no-such-file"]);
            let (code, printed) = branch.check();
            assert_eq!(code, Some(3), "{printed}");
            assert!(
                printed.contains("NOT CHECKED: the risk class: the paths"),
                "{printed}"
            );
            assert!(
                printed.contains("risk class: high (the paths it changes could not be listed)"),
                "{printed}"
            );
            assert!(!printed.contains("pr-check: passed"), "{printed}");
            branch.git(&["config", "--unset", "diff.orderFile"]);
        }
        // High, so a main that has moved fails it where low would pass.
        branch.main_moves("engine/src/moved.rs", "fn moved() {}\n");
        passes(branch.check());
        branch.git(&["config", "diff.orderFile", "no-such-file"]);
        fails(branch.check(), "main has moved: origin/main is no ancestor");
    }

    /// A symbolic link can stand for a high path under another name, so
    /// one the commit adds, points elsewhere or removes makes it high,
    /// wherever it is and whatever it points to.
    #[test]
    fn a_symbolic_link_the_commit_touches_makes_it_high() {
        use std::os::unix::fs::symlink;
        let branch = Branch::of_documents("link", Some("low: a note"));
        passes(branch.check());
        // Added: a name under `docs/` for product code.
        symlink("../engine/src", branch.work.join("docs/product")).unwrap();
        branch.git(&["add", "-A"]);
        branch.git(&["commit", "-q", "--amend", "--no-edit"]);
        fails(
            branch.check(),
            "the commit changes the symbolic link docs/product,",
        );
        branch.amend_without("docs/product");
        passes(branch.check());
        // Moved: git would report one renamed file, with no mode of its own.
        branch.git(&["mv", "docs/a-link.md", "docs/b-link.md"]);
        branch.git(&["commit", "-q", "--amend", "--no-edit"]);
        fails(
            branch.check(),
            "the commit changes the symbolic link docs/a-link.md,",
        );
        branch.git(&["mv", "docs/b-link.md", "docs/a-link.md"]);
        branch.git(&["commit", "-q", "--amend", "--no-edit"]);
        passes(branch.check());
        // Pointed elsewhere.
        std::fs::remove_file(branch.work.join("docs/a-link.md")).unwrap();
        symlink("decisions.md", branch.work.join("docs/a-link.md")).unwrap();
        branch.git(&["add", "-A"]);
        branch.git(&["commit", "-q", "--amend", "--no-edit"]);
        fails(
            branch.check(),
            "the commit changes the symbolic link docs/a-link.md,",
        );
        // Removed.
        branch.git(&["rm", "-q", "docs/a-link.md"]);
        branch.git(&["commit", "-q", "--amend", "--no-edit"]);
        fails(
            branch.check(),
            "the commit changes the symbolic link docs/a-link.md,",
        );
        // A file put in its place.
        branch.amend_with("docs/a-link.md", "A file.\n");
        fails(
            branch.check(),
            "the commit changes the symbolic link docs/a-link.md,",
        );
        // A commit of no task has no scope to contradict: it is high.
        branch.commit_message("docs: add a note\n");
        branch.main_moves("moved.md", "moved\n");
        let (code, printed) = branch.check();
        assert!(
            printed.contains("risk class: high (it changes the symbolic link docs/a-link.md)"),
            "{printed}"
        );
        fails(
            (code, printed),
            "main has moved: origin/main is no ancestor",
        );
    }

    /// A file moved out of such a path is changed under its old name too.
    #[test]
    fn a_file_moved_out_of_a_high_path_still_makes_the_commit_high() {
        let branch = Branch::of_documents("moved-out", Some("low: a note"));
        branch.git(&["mv", "engine/src/lib.rs", "docs/lib.rs"]);
        branch.git(&["commit", "-q", "--amend", "--no-edit"]);
        fails(branch.check(), "the commit changes engine/src/lib.rs,");
    }

    #[test]
    fn the_subject_has_the_form_of_a_title() {
        let branch = Branch::new("subject");
        for task in ["p7s-t001", "nope-t001"] {
            branch.file(&format!("docs/tasks/{task}.md"), "# An open task\n");
        }
        branch.git(&["add", "-A"]);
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

    /// The changelog, with these entries unreleased and one released.
    fn changelog(unreleased: &str) -> String {
        format!("# Changelog\n\n## Unreleased\n\n{unreleased}\n## 0.1.0\n\n- Old.\n")
    }

    /// The task list, with these rows of the number table and these entries,
    /// and a table that is not the numbers'.
    fn todo(rows: &str, entries: &str) -> String {
        format!(
            "# Tasks\n\n### Next task numbers\n\nThe next number.\n\n\
             | Scope | Next ID | Last taken |\n|---|---|---|\n{rows}\n\
             ## P0\n\n| A | B |\n|---|---|\n| `one` | two |\n\n\
             - [ ] **CRL-T003** fix: A first task.\n\
             - [ ] **CRL-T004** fix: An old task.\n\
             - [ ] **TSA-T001** fix: Another scope's.\n{entries}{LATER}"
        )
    }

    /// A NUL byte further from what comes after it than git shows lines
    /// around a change.
    const PICTURE: &str = "  A picture\0 is\n  more\n  than\n  three\n  lines\n  long.\n";
    const LATER: &str = "\n## P1\n\n- Later.\n";
    const TSA_ROW: &str = "| `TSA` | `TSA-T002` | TSA-T001 fix: An old task |\n";
    const CRL_ROW: &str = "| `CRL` | `CRL-T005` | CRL-T004 fix: An old task |\n";
    const LOW: Option<&str> = Some("low: a note");
    /// Product code of nine lines.
    const CODE: &str = "engine/src/rows.rs";
    const ROWS: &str = "// 1\n// 2\n// 3\n// 4\n// 5\n// 6\n// 7\n// 8\n// 9\n";

    /// A text to git, which looks for a NUL byte in the first 8000 bytes.
    fn late() -> String {
        format!("{}{PICTURE}", "  A line.\n".repeat(900))
    }

    /// A low-risk branch that writes each list, and the head it had before
    /// main moved.
    struct Rebase {
        branch: Branch,
        old: String,
    }

    impl Rebase {
        /// The commit adds a changelog entry of two lines, takes this
        /// number for a new task with a document, and lists it in the
        /// milestone. Main then writes these files.
        fn new(name: &str, main: &[(&str, &str)]) -> Self {
            let branch = Branch::based(name);
            branch.git(&["checkout", "-q", "main"]);
            branch.file(".gitattributes", &read(".gitattributes"));
            branch.file("CHANGELOG.md", &changelog("- First, in\n  two lines.\n"));
            branch.file(
                "TODO.md",
                &todo(&format!("{CRL_ROW}{TSA_ROW}"), "- One.\n- Two.\n- Three.\n"),
            );
            branch.file("milestones/0.1.0.txt", "required CRL-T002\n");
            branch.file("docs/picture", &format!("{PICTURE}  Its end.\n"));
            branch.file(CODE, ROWS);
            branch.file("docs/rows.md", ROWS);
            branch.file("docs/links.md", "No task is CRL-T050 yet.\n");
            branch.file("docs/twice.md", &ROWS.repeat(2));
            branch.file("docs/late", &late());
            branch.file("milestones/0.2.0.txt", "required CRL-T001\n");
            branch.git(&["add", "-A"]);
            branch.git(&["commit", "-q", "-m", "lists"]);
            branch.git(&["push", "-q", "origin", "main"]);
            branch.git(&["checkout", "-q", "-B", "a-task", "main"]);
            let branch = Branch::of_documents_on(branch, LOW);
            let old = Rebase::write(
                &branch,
                "CRL-T005",
                "- First, in\n  two lines.\n- Ours, which\n  goes on.\n",
            );
            branch.main_moves_in(main);
            branch.git(&["fetch", "-q", "origin", "main"]);
            Rebase { branch, old }
        }

        /// The branch's commit, amended to hold its lines of each list with
        /// the new task under this ID, on what main holds in the table.
        fn write(branch: &Branch, id: &str, unreleased: &str) -> String {
            let next = format!("CRL-T{:03}", id[5..].parse::<u32>().unwrap() + 1);
            let row = format!("| `CRL` | `{next}` | {id} fix: Ours |\n");
            let lower = id.to_lowercase();
            branch.file("CHANGELOG.md", &changelog(unreleased));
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
                    ("CHANGELOG.md", &changelog(&format!("{FIRST}{MAINS}"))),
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

        /// The commit before the rebase, made high risk: its scope says so,
        /// and it writes this line in the middle of the product code.
        fn high(&mut self, line: &str) {
            self.amend_old("docs/tasks/crl-t001.md", &scope_document(None));
            self.amend_old(CODE, &ROWS.replace("// 5", line));
        }

        /// The commit on the new main, its new task under the next number,
        /// and then this edit.
        fn renumber(&self, edit: &dyn Fn()) {
            let branch = &self.branch;
            branch.git(&["checkout", "-q", "-B", "a-task", "origin/main"]);
            for kept in ["notes.md", "docs/tasks/crl-t001.md", CODE] {
                branch.git(&["checkout", "-q", &self.old, "--", kept]);
            }
            Rebase::write(branch, "CRL-T006", &format!("{FIRST}{MAINS}{OURS}"));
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

        /// What the script says of the rebase, the description being this.
        fn says(&self, renumbered: &str, description: &str) -> String {
            let file = self.branch.top.join("description.md");
            std::fs::write(&file, description).unwrap();
            let (code, printed) = self.branch.check_with(
                "#!/bin/sh\nexit 0\n",
                &[
                    ("PR_CHECK_REBASED_FROM", Path::new(&self.old)),
                    ("PR_CHECK_RENUMBERED", Path::new(renumbered)),
                    ("PR_CHECK_DESCRIPTION", &file),
                ],
            );
            // Which it is fails nothing.
            passes((code, printed.clone()));
            printed
        }

        #[track_caller]
        fn needs_a_round(&self, renumbered: &str, because: &str) {
            let printed = self.says(renumbered, "## Outcome\nOne read.\n");
            assert!(!printed.contains("found no reason"), "{printed}");
            assert!(
                printed.lines().any(|line| line
                    .strip_prefix("rebase: a review round is due: ")
                    .is_some_and(|reason| reason.contains(because))),
                "{because}: {printed}"
            );
        }

        #[track_caller]
        fn gives_no_reason(&self, conflict: &str) {
            let printed = self.says("", "## Outcome\nOne read.\n");
            assert!(
                printed.contains(&format!("{FOUND_NONE}{} onto ", self.old))
                    && printed.contains(&format!("; in conflict: {conflict}; renumbered: nothing")),
                "{printed}"
            );
            assert!(!printed.contains("round is due"), "{printed}");
            // What the session has to read, and only the lists of it.
            for path in conflict.split(' ') {
                let shown = format!("diff --git a/{path} b/{path}\n");
                assert!(printed.contains(&shown), "{path}: {printed}");
            }
            assert!(!printed.contains("diff --git a/docs"), "{printed}");
        }
    }

    const MAINS_TASK: &str = "- [ ] **CRL-T005** fix: Main's,\n  which goes on too.\n";
    const FIRST: &str = "- First, in\n  two lines.\n";
    const OURS: &str = "- Ours, which\n  goes on.\n";
    const MAINS: &str = "- Main's, which\n  goes on too.\n";
    const MILESTONE: &str = "required CRL-T001\nrequired TSA-T002\n";
    const PAIR: &str = "CRL-T005=CRL-T006";
    const FOUND_NONE: &str = "rebase: this check found no reason for a round: from ";

    /// DOC-T042: while each side keeps its changelog entries the check has no
    /// reason for a round, and it has one for a commit changed anywhere else.
    #[test]
    fn a_changelog_conflict_alone_gives_no_reason() {
        let main = changelog(&format!("{FIRST}{MAINS}"));
        let rebase = Rebase::new("list-changelog", &[("CHANGELOG.md", &main)]);
        let good = changelog(&format!("{FIRST}{MAINS}{OURS}"));
        rebase.resolve(&[("CHANGELOG.md", &good)]);
        rebase.gives_no_reason("CHANGELOG.md");
        rebase.resolve(&[("CHANGELOG.md", &good), ("notes.md", "Another.\n")]);
        rebase.needs_a_round("", "notes.md was in conflict or is not as git merges it");
        rebase.resolve(&[("CHANGELOG.md", &good), ("docs/new.md", "")]);
        rebase.needs_a_round("", "docs/new.md was in conflict or is not as git merges it");
        rebase.resolve(&[("CHANGELOG.md", &good)]);
        let message = Rebase::message("CRL-T005").replace("not two", "not 2");
        rebase.branch.commit_message(&message);
        rebase.needs_a_round("", "the message changed");
    }

    /// An entry is compared whole: one lost, edited, split, extended or put
    /// together from two is a reason, and the order is none.
    #[test]
    fn an_entry_of_the_changelog_is_compared_whole() {
        let main = changelog(&format!("{FIRST}{MAINS}"));
        let mut rebase = Rebase::new(
            "list-entries",
            &[("CHANGELOG.md", &main), ("milestones/0.2.0.txt", MILESTONE)],
        );
        rebase.resolve(&[("CHANGELOG.md", &changelog(&format!("{FIRST}{OURS}{MAINS}")))]);
        rebase.gives_no_reason("CHANGELOG.md milestones/0.2.0.txt");
        let reason = "does not change the items of CHANGELOG.md it changed before";
        for lines in [
            format!("{FIRST}{MAINS}"),
            format!("{FIRST}{OURS}"),
            format!("{FIRST}{MAINS}- Ours, which\n"),
            format!("{FIRST}{MAINS}- Ours, which\n  went on.\n"),
            format!("{FIRST}{MAINS}- Ours, which  goes on.\n"),
            format!("{FIRST}{MAINS}{OURS}{OURS}"),
            format!("{FIRST}- Ours, which\n{MAINS}  goes on.\n"),
            format!("{FIRST}- Main's, which\n{OURS}  goes on too.\n"),
            format!("- First, in\n{OURS}  two lines.\n{MAINS}"),
            format!("{FIRST}{MAINS}\n  goes on.\n- Ours, which\n"),
        ] {
            rebase.resolve(&[("CHANGELOG.md", &changelog(&lines))]);
            rebase.needs_a_round("", reason);
        }
        // A heading that ours adds is an item, and no part of main's entry.
        let plain = rebase.old.clone();
        let fixed = |entries: &str| changelog(&format!("{entries}\n### Fixed\n\n{OURS}"));
        rebase.amend_old("CHANGELOG.md", &fixed(FIRST));
        rebase.resolve(&[("CHANGELOG.md", &fixed(&format!("{FIRST}{MAINS}")))]);
        rebase.gives_no_reason("milestones/0.2.0.txt");
        rebase.old = plain;
        // An entry with a blank line in it, ours and then main's.
        let more = format!("{FIRST}\n  A further paragraph.\n");
        rebase.amend_old("CHANGELOG.md", &changelog(&format!("{more}{OURS}")));
        rebase.resolve(&[("CHANGELOG.md", &changelog(&format!("{more}{MAINS}{OURS}")))]);
        rebase.gives_no_reason("milestones/0.2.0.txt");
        for lines in [
            format!("{FIRST}{MAINS}\n  A further paragraph.\n{OURS}"),
            format!("{FIRST}  A further paragraph.\n{MAINS}{OURS}"),
        ] {
            rebase.resolve(&[("CHANGELOG.md", &changelog(&lines))]);
            rebase.needs_a_round("", reason);
        }
    }

    /// Main released what was unreleased: its first entry since and ours
    /// stand under "Unreleased", and one under the release is a reason.
    #[test]
    fn an_entry_under_a_release_gives_a_reason() {
        let released = |entries: &str, under: &str| {
            format!(
                "# Changelog\n\n## Unreleased\n\n{entries}## 0.2.0\n\n{FIRST}{under}\n## 0.1.0\n\n- Old.\n"
            )
        };
        let main = released(&format!("{MAINS}\n"), "");
        let rebase = Rebase::new(
            "list-released",
            &[("CHANGELOG.md", &main), ("milestones/0.2.0.txt", MILESTONE)],
        );
        rebase.resolve(&[("CHANGELOG.md", &released(&format!("{MAINS}{OURS}\n"), ""))]);
        rebase.gives_no_reason("milestones/0.2.0.txt");
        // Reworded there, and added there, which another check fails.
        let ours = released(&format!("{MAINS}{OURS}\n"), "");
        rebase.resolve(&[("CHANGELOG.md", &ours.replace("- First", "- 1st"))]);
        rebase.needs_a_round(
            "",
            "CHANGELOG.md was in conflict or is not as git merges it",
        );
        rebase.resolve(&[("CHANGELOG.md", &released(&format!("{MAINS}\n"), OURS))]);
        let (code, printed) = rebase.run(&[]);
        assert!(printed.contains("round is due"), "{printed}");
        fails((code, printed), "CHANGELOG.md has more entries under");
    }

    /// A conflict in any other text, beside a list's or alone, is no list's.
    #[test]
    fn a_conflict_outside_a_list_gives_a_reason() {
        let main = changelog(&format!("{FIRST}{MAINS}"));
        let rebase = Rebase::new(
            "list-and-note",
            &[("CHANGELOG.md", &main), ("notes.md", "Main's note.\n")],
        );
        let good = changelog(&format!("{FIRST}{MAINS}{OURS}"));
        rebase.resolve(&[("CHANGELOG.md", &good), ("notes.md", "A note.\n")]);
        rebase.needs_a_round("", "notes.md was in conflict or is not as git merges it");
        // The task list's entries are no such list, with no task renumbered:
        // its number table is, and no other table.
        let entries = "- One.\n- Two.\n- Three.\n- Main's.\n";
        let list = todo(&format!("{CRL_ROW}{TSA_ROW}"), entries);
        let rebase = Rebase::new("list-tasks", &[("TODO.md", &list)]);
        let ours = std::fs::read_to_string(rebase.branch.work.join("TODO.md")).unwrap();
        let both = ours.replace("- Three.\n", "- Three.\n- Main's.\n");
        rebase.resolve(&[("TODO.md", &both)]);
        rebase.needs_a_round("", "TODO.md was in conflict or is not as git merges it");
        let main = changelog(&format!("{FIRST}{MAINS}"));
        let rebase = Rebase::new("list-other-table", &[("CHANGELOG.md", &main)]);
        rebase.resolve(&[
            ("CHANGELOG.md", &good),
            ("TODO.md", &ours.replace("| two |", "| 2 |")),
        ]);
        rebase.needs_a_round("", "TODO.md was in conflict or is not as git merges it");
        // A file beside the milestones that is none.
        let rebase = Rebase::new(
            "list-beside",
            &[
                ("CHANGELOG.md", &main),
                ("milestones/notes.md", "Main's.\n"),
            ],
        );
        rebase.resolve(&[
            ("CHANGELOG.md", &good),
            ("milestones/notes.md", "Another.\n"),
        ]);
        rebase.needs_a_round("", "milestones/notes.md was in conflict or is not");
        // A file main removed and the commit changed: git leaves it as the
        // commit has it, and says it is in conflict.
        let rebase = Rebase::new("list-gone", &[("notes.md", "")]);
        rebase.resolve(&[("notes.md", "A note.\n")]);
        rebase.needs_a_round("", "notes.md was in conflict or is not as git merges it");
    }

    /// A row of another scope beside ours is in conflict too, with no task
    /// renumbered; and a milestone's lines are its items.
    #[test]
    fn the_number_table_and_the_milestone_are_lists() {
        let tsa = "| `TSA` | `TSA-T003` | TSA-T002 fix: Main's |\n";
        let list = todo(&format!("{CRL_ROW}{tsa}"), "- One.\n- Two.\n- Three.\n");
        let rebase = Rebase::new(
            "list-table",
            &[("TODO.md", &list), ("milestones/0.2.0.txt", MILESTONE)],
        );
        let ours = std::fs::read_to_string(rebase.branch.work.join("TODO.md")).unwrap();
        let good = ours.replace(TSA_ROW, tsa);
        rebase.resolve(&[("TODO.md", &good)]);
        rebase.gives_no_reason("TODO.md milestones/0.2.0.txt");
        for bad in [ours, good.replace(tsa, ""), good.replace("T006", "T007")] {
            rebase.resolve(&[("TODO.md", &bad)]);
            rebase.needs_a_round("", "does not change the items of TODO.md");
        }
        // A list the commit did not change before.
        let more = "required CRL-T002\nrequired CRL-T003\n";
        rebase.resolve(&[("TODO.md", &good), ("milestones/0.1.0.txt", more)]);
        rebase.needs_a_round("", "does not change the items of milestones/0.1.0.txt");
        for lost in ["if-ready CRL-T005\n", "required TSA-T002\n"] {
            let kept = "required CRL-T001\nif-ready CRL-T005\nrequired TSA-T002\n";
            rebase.resolve(&[
                ("TODO.md", &good),
                ("milestones/0.2.0.txt", &kept.replace(lost, "")),
            ]);
            rebase.needs_a_round("", "does not change the items of milestones/0.2.0.txt");
        }
    }

    /// With no reason, what was put together by hand in the three lists is
    /// printed for the session to read: both sides as git left them, and what
    /// the head has. With a reason nothing is.
    #[test]
    fn what_was_put_together_by_hand_is_printed() {
        let tsa = "| `TSA` | `TSA-T003` | TSA-T002 fix: Main's |\n";
        let list = todo(&format!("{CRL_ROW}{tsa}"), "- One.\n- Two.\n- Three.\n");
        let main = changelog(&format!("{FIRST}{MAINS}"));
        let rebase = Rebase::new(
            "list-printed",
            &[
                ("CHANGELOG.md", &main),
                ("TODO.md", &list),
                ("milestones/0.2.0.txt", MILESTONE),
            ],
        );
        let ours = std::fs::read_to_string(rebase.branch.work.join("TODO.md")).unwrap();
        let good = changelog(&format!("{FIRST}{MAINS}{OURS}"));
        rebase.resolve(&[
            ("CHANGELOG.md", &good),
            ("TODO.md", &ours.replace(TSA_ROW, tsa)),
        ]);
        rebase.gives_no_reason("CHANGELOG.md TODO.md milestones/0.2.0.txt");
        let printed = rebase.says("", "");
        assert!(printed.contains(&format!("\n-{TSA_ROW}")), "{printed}");
        assert!(printed.contains(&format!("\n+{tsa}")), "{printed}");
        rebase.resolve(&[("CHANGELOG.md", &good), ("TODO.md", &ours)]);
        let printed = rebase.says("", "");
        assert!(!printed.contains("diff --git"), "{printed}");
    }

    /// What no line shows: a list's mode, and a list with no line.
    #[test]
    fn a_change_to_a_list_that_shows_no_line_gives_a_reason() {
        let main = changelog(&format!("{FIRST}{MAINS}"));
        let rebase = Rebase::new("list-modes", &[("CHANGELOG.md", &main)]);
        let good = changelog(&format!("{FIRST}{MAINS}{OURS}"));
        let branch = &rebase.branch;
        for path in ["CHANGELOG.md", "TODO.md", "milestones/0.2.0.txt"] {
            rebase.resolve(&[("CHANGELOG.md", &good)]);
            let file = branch.work.join(path);
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o755)).unwrap();
            branch.git(&["commit", "-qa", "--amend", "--no-edit"]);
            rebase.needs_a_round("", &format!("{path} was in conflict or is not"));
        }
        rebase.resolve(&[("CHANGELOG.md", &good), ("milestones/9.9.9.txt", "")]);
        let (_, printed) = rebase.run(&[]);
        let because = "round is due: milestones/9.9.9.txt was in conflict or is not";
        assert!(printed.contains(because), "{printed}");
        // The base has no such file to compare its lines with.
        gives_no_answer(&printed);
    }

    /// Main took the new task's number, and its entry stands where ours does:
    /// there is no reason when nothing but the number changed, and one for an
    /// old number left or an entry that is not whole.
    #[test]
    fn a_renumbered_task_gives_no_reason() {
        let rebase = Rebase::taken("list-renumbered", "A note.\n");
        let branch = &rebase.branch;
        rebase.renumber(&|| {});
        let printed = rebase.says(PAIR, "## Follow-ups\n- CRL-T006, not CRL-T0051\n");
        assert!(
            printed.contains("; in conflict: CHANGELOG.md TODO.md; renumbered: CRL-T005=CRL-T006"),
            "{printed}"
        );
        // Not said to be renumbered, it is another change.
        rebase.needs_a_round("", "docs/tasks/crl-t006.md was in conflict or is not");
        // The old name left in each place that held it, a file's name too.
        let other = |path: &str| format!("{path} was in conflict or is not as git merges it");
        rebase.renumber(&|| branch.file("docs/tasks/crl-t006.md", "# CRL-T005 Ours\n"));
        rebase.needs_a_round(PAIR, &other("docs/tasks/crl-t006.md"));
        rebase.renumber(&|| branch.file("docs/links.md", "[Ours](tasks/crl-t005.md)\n"));
        rebase.needs_a_round(PAIR, &other("docs/links.md"));
        rebase.renumber(&|| {
            branch.git(&["mv", "docs/crl-t006-notes.md", "docs/crl-t005-notes.md"]);
        });
        rebase.needs_a_round(PAIR, &other("docs/crl-t005-notes.md"));
        let milestone = "required CRL-T001\nif-ready CRL-T005\n";
        rebase.renumber(&|| branch.file("milestones/0.2.0.txt", milestone));
        rebase.needs_a_round(PAIR, "does not change the items of milestones/0.2.0.txt");
        rebase.renumber(&|| {});
        branch.commit_message(&Rebase::message("CRL-T005"));
        rebase.needs_a_round(PAIR, "the message changed");
        // Another line of the task list: an old task's of the scope, another
        // scope's or one after the new ones.
        for (from, to) in [
            ("An old task.", "An older task."),
            ("Another scope's.", "Some scope's."),
            ("- Later.", "- Late."),
        ] {
            rebase.renumber(&|| {
                let todo = std::fs::read_to_string(branch.work.join("TODO.md")).unwrap();
                branch.file("TODO.md", &todo.replace(from, to));
            });
            rebase.needs_a_round(PAIR, &other("TODO.md"));
        }
        // The two entries: ours lost, cut, or inside main's, and main's cut.
        let ours = "- [ ] **CRL-T006** fix: Ours, in docs/tasks/crl-t006.md,\n  which goes on.\n";
        let (start, rest) = MAINS_TASK.split_at(MAINS_TASK.find("\n").unwrap() + 1);
        for entries in [
            MAINS_TASK.to_owned(),
            format!("{MAINS_TASK}{}", ours.replace("  which goes on.\n", "")),
            format!("{start}{ours}{rest}"),
            format!("{start}{ours}"),
        ] {
            rebase.renumber(&|| rebase.entries(&entries));
            rebase.needs_a_round(PAIR, "does not change the items of TODO.md");
        }
        rebase.renumber(&|| rebase.entries(&format!("{ours}{MAINS_TASK}")));
        let printed = rebase.says(PAIR, "## Outcome\nOne read.\n");
        assert!(printed.contains(FOUND_NONE), "{printed}");
    }

    /// A commit that removes a file, which has nothing to be renumbered in.
    #[test]
    fn a_file_the_commit_removes_gives_no_reason() {
        let mut rebase = Rebase::taken("list-removed", "A note.\n");
        let branch = &rebase.branch;
        branch.git(&["rm", "-q", "docs/crl.md"]);
        branch.git(&["commit", "-q", "--amend", "--no-edit"]);
        rebase.old = branch.git(&["rev-parse", "HEAD"]);
        rebase.renumber(&|| {
            rebase.branch.git(&["rm", "-q", "docs/crl.md"]);
        });
        let printed = rebase.says(PAIR, "## Outcome\nOne read.\n");
        assert!(printed.contains(FOUND_NONE), "{printed}");
    }

    /// The description is read for the old ID, and a pair, of this
    /// renumbering or an earlier one, is none.
    #[test]
    fn the_description_of_a_renumbered_task_is_read() {
        let rebase = Rebase::taken("list-description", "A note.\n");
        rebase.renumber(&|| {});
        for (text, free) in [
            ("CRL-T006, once CRL-T005=CRL-T006", true),
            ("renumbered: CRL-T004=CRL-T005", true),
            ("CRL-T005", false),
            ("docs/tasks/crl-t005.md", false),
            ("CRL-T0051", true),
        ] {
            let printed = rebase.says(PAIR, &format!("## Follow-ups\n- {text}\n"));
            let holds = "the description holds the number of a renumbered task";
            assert_eq!(printed.contains(FOUND_NONE), free, "{text}: {printed}");
            assert_eq!(printed.contains(holds), !free, "{text}: {printed}");
        }
    }

    /// A pair that is not what the head did, and one whose new number main
    /// took too, whose entry may already have left the task list.
    #[test]
    fn a_wrong_pair_gives_a_reason() {
        let rebase = Rebase::taken("list-pairs", "A note.\n");
        rebase.renumber(&|| {});
        for pairs in [
            "CRL-T004=CRL-T006",
            "CRL-T050=CRL-T051",
            "CRL-T005=CRL-T007",
            "TSA-T001=TSA-T002",
        ] {
            rebase.needs_a_round(pairs, "docs/tasks/crl-t006.md was in conflict or is not");
        }
        let row = "| `CRL` | `CRL-T007` | CRL-T006 fix: Main's too |\n";
        let list = todo(&format!("{row}{TSA_ROW}"), "- One.\n- Two.\n- Three.\n");
        let rebase = Rebase::taken_by("list-taken-too", "A note.\n", &list);
        rebase.renumber(&|| {});
        rebase.needs_a_round(PAIR, "CRL-T005=CRL-T006 takes a number that main has");
    }

    /// DOC-T060: a pair whose old ID is no new task of the old commit, or whose
    /// new one is none of the head, is a reason: it takes the scope's row and
    /// its entries from that ID on out of what is compared.
    #[test]
    fn a_pair_of_no_new_task_gives_a_reason() {
        let mains_old = |pair: &str| format!("{pair} renumbers a task that main had");
        // Main and the commit edit entries of old tasks that stand together.
        let list = todo(&format!("{CRL_ROW}{TSA_ROW}"), "- One.\n- Two.\n- Three.\n");
        let mains = list.replace("A first task.", "A first task of main's.");
        let mut rebase = Rebase::new("pair-entries", &[("TODO.md", &mains)]);
        let ours = std::fs::read_to_string(rebase.branch.work.join("TODO.md")).unwrap();
        let ours = ours.replace("An old task.\n", "An old task of ours.\n");
        rebase.amend_old("TODO.md", &ours);
        rebase.amend_old("notes.md", "See CRL-T003.\n");
        let both = ours.replace("A first task.", "A first task of main's.");
        rebase.resolve(&[("TODO.md", &both)]);
        rebase.needs_a_round("", "TODO.md was in conflict or is not as git merges it");
        let pair = "CRL-T002=CRL-T014";
        rebase.needs_a_round(pair, &mains_old(pair));
        // An old task given a number in the commit's own words.
        rebase.resolve(&[("TODO.md", &both), ("notes.md", "See CRL-T014.\n")]);
        let pair = "CRL-T003=CRL-T014";
        rebase.needs_a_round(pair, &mains_old(pair));
        // An ID that stands nowhere but in a longer one and in a line that the
        // commit takes out: the row of its scope is not compared.
        let main = changelog(&format!("{FIRST}{MAINS}"));
        let good = changelog(&format!("{FIRST}{MAINS}{OURS}"));
        let mut rebase = Rebase::new("pair-nowhere", &[("CHANGELOG.md", &main)]);
        rebase.amend_old("notes.md", "CRL-T0500\n");
        let row = "| `CRL` | `CRL-T006` | CRL-T005 fix: Ours |\n";
        let other = row.replace("Ours", "Others");
        let ours = std::fs::read_to_string(rebase.branch.work.join("TODO.md")).unwrap();
        let head = [
            ("CHANGELOG.md", good.as_str()),
            ("TODO.md", &ours.replace(row, &other)),
        ];
        rebase.resolve(&head);
        rebase.needs_a_round(
            "CRL-T050=CRL-T051",
            &format!("CRL-T050 stands nowhere in what {} adds", rebase.old),
        );
        // An ID that the commit holds in its row or in its message alone, and a
        // new one that the head does not hold.
        let branch = &rebase.branch;
        branch.git(&["checkout", "-q", "-B", "a-task", &rebase.old]);
        for path in ["docs/tasks/crl-t005.md", "docs/crl-t005-notes.md"] {
            branch.git(&["rm", "-q", path]);
        }
        branch.git(&[
            "checkout",
            "-q",
            "HEAD~",
            "--",
            "milestones",
            "docs/links.md",
        ]);
        for (last, ends) in [("CRL-T005 fix: Ours", ""), ("Ours", "\nNew: CRL-T005\n")] {
            let branch = &rebase.branch;
            let message = format!("{SUBJECT}\n\nOne read, not two.\n{ends}");
            let row = format!("| `CRL` | `CRL-T006` | {last} |\n");
            if !ends.is_empty() {
                branch.git(&["checkout", "-q", "-B", "a-task", &rebase.old]);
            }
            branch.file("TODO.md", &list.replace(CRL_ROW, &row));
            branch.git(&["add", "-A"]);
            branch.commit_message(&message);
            rebase.old = rebase.branch.git(&["rev-parse", "HEAD"]);
            let row = row.replace("T006", "T007").replace("T005", "T006");
            let list = list.replace(CRL_ROW, &row);
            rebase.resolve(&[("CHANGELOG.md", &good), ("TODO.md", &list)]);
            rebase
                .branch
                .commit_message(&message.replace("T005", "T006"));
            let printed = rebase.says(PAIR, "## Outcome\nOne read.\n");
            assert!(printed.contains(FOUND_NONE), "{printed}");
            let head = rebase.branch.git(&["rev-parse", "HEAD"]);
            rebase.needs_a_round(
                "CRL-T005=CRL-T008",
                &format!("CRL-T008 stands nowhere in what {head} adds"),
            );
        }
    }

    /// Two new tasks of which main took the first number: that one takes the
    /// number after the second. One not said to be renumbered is a reason.
    #[test]
    fn the_first_of_two_new_tasks_goes_past_the_second() {
        let rebase = Rebase::taken("list-two", "A note.\n");
        let branch = &rebase.branch;
        let commit = |ids: [&str; 2], next: &str, last: &str, mains: &str| {
            let row = format!("| `CRL` | `{next}` | {last} fix: Ours |\n");
            let tasks = ids.map(|id| format!("- [ ] **{id}** fix: Ours,\n  for {id}.\n"));
            let entries = format!("- One.\n- Two.\n- Three.\n{mains}{}", tasks.concat());
            branch.file("docs/tasks/crl-t001.md", &scope_document(LOW));
            branch.file("TODO.md", &todo(&format!("{row}{TSA_ROW}"), &entries));
            for id in ids {
                let path = format!("docs/tasks/{}.md", id.to_lowercase());
                branch.file(&path, &format!("{id} ours\n"));
            }
            branch.git(&["add", "-A"]);
            branch.commit_message(&format!("{SUBJECT}\n\nFollow-ups: {}\n", ids.join(", ")));
            branch.git(&["rev-parse", "HEAD"])
        };
        branch.git(&["checkout", "-q", "-B", "a-task", "origin/main~1"]);
        let old = commit(["CRL-T005", "CRL-T006"], "CRL-T007", "CRL-T006", "");
        let both = |ids, next, last| {
            branch.git(&["checkout", "-q", "-B", "a-task", "origin/main"]);
            commit(ids, next, last, MAINS_TASK);
        };
        let run = |pairs: &str| {
            let old = Path::new(&old);
            let file = branch.top.join("description.md");
            write(&file, "## Outcome\nOne read.\n");
            let variables = [
                ("PR_CHECK_REBASED_FROM", old),
                ("PR_CHECK_RENUMBERED", Path::new(pairs)),
                ("PR_CHECK_DESCRIPTION", &file),
            ];
            branch.check_with("#!/bin/sh\nexit 0\n", &variables).1
        };
        both(["CRL-T007", "CRL-T006"], "CRL-T008", "CRL-T007");
        let printed = run("CRL-T005=CRL-T007");
        assert!(printed.contains(FOUND_NONE), "{printed}");
        both(["CRL-T007", "CRL-T008"], "CRL-T009", "CRL-T008");
        let printed = run("CRL-T006=CRL-T008 CRL-T005=CRL-T007");
        assert!(printed.contains(FOUND_NONE), "{printed}");
        let printed = run("CRL-T005=CRL-T007");
        assert!(
            printed.contains("round is due: docs/tasks/crl-t008.md was in conflict"),
            "{printed}"
        );
    }

    /// The number is renamed where the ID stands whole, in capitals or in
    /// lower case; a longer number and another scope's task are other things.
    #[test]
    fn only_a_whole_id_is_renumbered() {
        let note = "CRL-T005,CRL-T005 (crl-t005), CRL-T0051, crl-t0051, TSA-T005.\n";
        let rebase = Rebase::taken("list-whole", note);
        let renamed = note.replace(
            "CRL-T005,CRL-T005 (crl-t005)",
            "CRL-T006,CRL-T006 (crl-t006)",
        );
        rebase.renumber(&|| rebase.branch.file("notes.md", &renamed));
        let printed = rebase.says(PAIR, "## Outcome\nOne read.\n");
        assert!(printed.contains(FOUND_NONE), "{printed}");
        for (from, to) in [("CRL-T0051", "CRL-T0061"), ("crl-t0051", "crl-t0061")] {
            let other = renamed.replace(from, to);
            rebase.renumber(&|| rebase.branch.file("notes.md", &other));
            rebase.needs_a_round(PAIR, "notes.md was in conflict or is not");
        }
    }

    /// A NUL byte ends what some tools read, and a shell drops it.
    #[test]
    fn a_file_with_a_nul_byte_gives_a_reason() {
        let main = changelog(&format!("{FIRST}{MAINS}"));
        let mut rebase = Rebase::new("list-nul", &[("CHANGELOG.md", &main)]);
        let good = changelog(&format!("{FIRST}{MAINS}{OURS}"));
        let because = "a file the commit changes holds a NUL byte";
        rebase.resolve(&[("CHANGELOG.md", &good.replace("goes on.", "goes\0 on."))]);
        rebase.needs_a_round("", because);
        // In a line far from what the commit changes, and in a file it only
        // moves.
        let picture = format!("{PICTURE}  Our end.\n");
        let mut other = Rebase::new("list-picture", &[("CHANGELOG.md", &main)]);
        let plain = other.old.clone();
        other.amend_old("docs/picture", &picture);
        other.resolve(&[("CHANGELOG.md", &good)]);
        other.needs_a_round("", because);
        other
            .branch
            .git(&["checkout", "-q", "-B", "a-task", &plain]);
        other.branch.git(&["mv", "docs/picture", "docs/moved"]);
        other.branch.git(&["commit", "-q", "--amend", "--no-edit"]);
        other.old = other.branch.git(&["rev-parse", "HEAD"]);
        other.resolve(&[("CHANGELOG.md", &good)]);
        other.needs_a_round("", because);
        // In the old commit alone.
        let old = changelog(&format!("{FIRST}{OURS}"));
        rebase.amend_old("CHANGELOG.md", &old.replace("goes on.", "goes\0 on."));
        rebase.resolve(&[("CHANGELOG.md", &good)]);
        rebase.needs_a_round("", because);
        // Far from the change, in the old commit's file alone, as main took
        // the byte out, and in the head's alone, as main put it in.
        let plain = |text: &str| text.replace('\0', "");
        let mains = plain(&format!("{PICTURE}  Its end.\n"));
        let files = [("CHANGELOG.md", main.as_str()), ("docs/picture", &mains)];
        let mut gone = Rebase::new("list-nul-gone", &files);
        gone.amend_old("docs/picture", &picture);
        gone.resolve(&[("CHANGELOG.md", &good), ("docs/picture", &plain(&picture))]);
        gone.needs_a_round("", because);
        let first = "- First\0, in\n  two lines.\n";
        let long = "- Main's,\n  which\n  goes\n  on\n  too.\n";
        let main = changelog(&format!("{first}{long}"));
        let come = Rebase::new("list-nul-come", &[("CHANGELOG.md", &main)]);
        let good = changelog(&format!("{first}{long}{OURS}"));
        come.resolve(&[("CHANGELOG.md", &good)]);
        come.needs_a_round("", because);
    }

    /// DOC-T060: a high-risk commit whose rebase changed the lists alone gives
    /// no reason, with a script, a skill, a case's text and product code in it,
    /// and one whose code was in conflict or edited gives one.
    #[test]
    fn a_high_risk_commit_with_a_list_conflict_alone_gives_no_reason() {
        let main = changelog(&format!("{FIRST}{MAINS}"));
        let good = changelog(&format!("{FIRST}{MAINS}{OURS}"));
        let mut rebase = Rebase::new("high-list", &[("CHANGELOG.md", &main)]);
        rebase.high("ours();");
        for path in ["tests/cases.json", ".claude/skills/a/SKILL.md"] {
            rebase.amend_old(path, "Ours.\n");
        }
        let script = rebase.branch.work.join("scripts/a.sh");
        write(&script, "true\n");
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        rebase.amend_old("notes.md", "A note.\n");
        assert!(
            rebase
                .branch
                .git(&["ls-tree", &rebase.old, "scripts/a.sh"])
                .starts_with("100755")
        );
        rebase.resolve(&[("CHANGELOG.md", &good)]);
        rebase.gives_no_reason("CHANGELOG.md");
        // Its code edited in the rebase.
        let other = ROWS.replace("// 5", "others();");
        rebase.resolve(&[("CHANGELOG.md", &good), (CODE, &other)]);
        rebase.needs_a_round("", &format!("{CODE} was in conflict or is not"));
        // Its code in conflict with main's, whichever side was kept.
        let mains = ROWS.replace("// 5", "mains();");
        let files = [("CHANGELOG.md", main.as_str()), (CODE, &mains)];
        let mut rebase = Rebase::new("high-code", &files);
        rebase.high("ours();");
        let ours = ROWS.replace("// 5", "ours();");
        for kept in [ours, mains.replace("mains();", "mains();\nours();")] {
            rebase.resolve(&[("CHANGELOG.md", &good), (CODE, &kept)]);
            rebase.needs_a_round("", &format!("{CODE} was in conflict or is not"));
        }
    }

    /// The owner did not free a high-risk commit where main changed a line
    /// beside its own, which git merges with no conflict: one of the three
    /// lines around it, by a blank alone too, and not one further off or beside
    /// its lines of a list.
    /// For a low-risk commit it is none.
    #[test]
    fn a_line_beside_a_high_risk_commits_own_gives_a_reason() {
        let main = changelog(&format!("{FIRST}{MAINS}"));
        let good = changelog(&format!("{FIRST}{MAINS}{OURS}"));
        let because = "the high-risk commit's patch changed, the lists aside: for example, main changed a line beside one of its own, or took one";
        for (name, line, to, near) in [
            ("near", "// 2", "mains();", true),
            ("blank", "// 3", "//  3", true),
            ("far", "// 1", "mains();", false),
        ] {
            let mains = ROWS.replace(line, to);
            let files = [("CHANGELOG.md", main.as_str()), (CODE, &mains)];
            let mut rebase = Rebase::new(&format!("high-{name}"), &files);
            rebase.high("ours();");
            rebase.resolve(&[("CHANGELOG.md", &good)]);
            if near {
                rebase.needs_a_round("", because);
            } else {
                rebase.gives_no_reason("CHANGELOG.md");
            }
        }
        // The same of a document, in a commit that is low risk and then high.
        let mains = ROWS.replace("// 2", "Main's.");
        let files = [("CHANGELOG.md", main.as_str()), ("docs/rows.md", &mains)];
        let mut rebase = Rebase::new("high-document", &files);
        rebase.amend_old("docs/rows.md", &ROWS.replace("// 5", "Ours."));
        rebase.resolve(&[("CHANGELOG.md", &good)]);
        let printed = rebase.says("", "");
        assert!(printed.contains(FOUND_NONE), "{printed}");
        rebase.amend_old("docs/tasks/crl-t001.md", &scope_document(None));
        rebase.resolve(&[("CHANGELOG.md", &good)]);
        rebase.needs_a_round("", because);
    }

    /// A high-risk commit is rebased with no conflict too. Main's row beside
    /// its own in a list gives no reason then, a line beside its code gives
    /// one, and a commit that came out unchanged is not what the check is for,
    /// whatever its files hold. A low-risk one has no such rebase.
    #[test]
    fn a_high_risk_rebase_without_a_conflict_is_compared() {
        let row = "| `P7S` | `P7S-T001` | none yet |\n";
        let entries = "- One.\n- Two.\n- Three.\n";
        let list = todo(&format!("{CRL_ROW}{TSA_ROW}{row}"), entries);
        let mut rebase = Rebase::new("high-row", &[("TODO.md", &list)]);
        rebase.resolve(&[]);
        let not_for = "rebase: git reports no conflict between ";
        let printed = rebase.says("", "");
        assert!(printed.contains(not_for), "{printed}");
        rebase.high("ours();");
        rebase.resolve(&[]);
        let printed = rebase.says("", "");
        assert!(printed.contains(FOUND_NONE), "{printed}");
        assert!(
            printed.contains("; in conflict: nothing; renumbered: nothing\n"),
            "{printed}"
        );
        let mains = ROWS.replace("// 2", "mains();");
        let mut rebase = Rebase::new("high-clean", &[(CODE, &mains)]);
        rebase.high("ours();");
        rebase.resolve(&[]);
        rebase.needs_a_round("", "the high-risk commit's patch changed");
        // Unchanged, with a file that is a reason where the check compares.
        let mut rebase = Rebase::new("high-same", &[("moved.md", "moved\n")]);
        rebase.high("ours();");
        rebase.amend_old("docs/picture", &format!("{PICTURE}  Our end.\n"));
        rebase.resolve(&[]);
        let printed = rebase.says("", "");
        assert!(printed.contains(not_for), "{printed}");
        assert!(!printed.contains("round is due"), "{printed}");
        let message = Rebase::message("CRL-T005").replace("not two", "not 2");
        rebase.branch.commit_message(&message);
        rebase.needs_a_round("", "the message changed");
    }

    /// DOC-T060: with no conflict, what the patch ID does not show has the
    /// commit compared too: bytes after a NUL, of the commit or of main beside
    /// it, and a change put by hand in another place that reads the same.
    #[test]
    fn a_high_risk_commit_changed_under_the_same_patch_id_gives_a_reason() {
        let is_not_the_merge = |path: &str| format!("{path} was in conflict or is not as git");
        let unchanged = |rebase: &Rebase| {
            rebase.resolve(&[]);
            let printed = rebase.says("", "");
            assert!(
                printed.contains("its patch and message are unchanged"),
                "{printed}"
            );
            assert!(!printed.contains("round is due"), "{printed}");
        };
        let fixture = "tests/fixtures/x.bin";
        let mut rebase = Rebase::new("same-fixture", &[("moved.md", "moved\n")]);
        rebase.high("ours();");
        rebase.amend_old(fixture, "a\0b");
        unchanged(&rebase);
        rebase.resolve(&[(fixture, "a\0c")]);
        rebase.needs_a_round("", &is_not_the_merge(fixture));
        let place =
            |first: &str, second: &str| ROWS.replace("// 5", first) + &ROWS.replace("// 5", second);
        let mut rebase = Rebase::new("same-twice", &[("moved.md", "moved\n")]);
        rebase.high("ours();");
        rebase.amend_old("docs/twice.md", &place("Ours.", "// 5"));
        unchanged(&rebase);
        rebase.resolve(&[("docs/twice.md", &place("// 5", "Ours."))]);
        rebase.needs_a_round("", &is_not_the_merge("docs/twice.md"));
        let mains = late().replace("\0 is", "\0 was");
        let mut rebase = Rebase::new("same-late", &[("docs/late", &mains)]);
        rebase.high("ours();");
        rebase.amend_old("docs/late", &late().replace("  than\n", "  then\n"));
        rebase.resolve(&[]);
        rebase.needs_a_round("", "the high-risk commit's patch changed");
        // The NUL byte itself, which main took out or made another byte, each
        // that stands for it in an ID among them.
        for (at, byte) in ["", "\u{1}", "\u{2}"].into_iter().enumerate() {
            let mains = late().replace('\0', byte);
            let mut rebase = Rebase::new(&format!("same-nul-{at}"), &[("docs/late", &mains)]);
            rebase.high("ours();");
            rebase.amend_old("docs/late", &late().replace("  than\n", "  then\n"));
            rebase.resolve(&[]);
            rebase.needs_a_round("", "the high-risk commit's patch changed");
        }
    }

    /// DOC-T060: a file that a high-risk commit moves is compared with the one
    /// it was. A line of main's far from the commit's own in it gives no
    /// reason, with a list's row changed or not, and one beside gives one.
    #[test]
    fn a_file_a_high_risk_commit_moves_is_compared_with_the_one_it_was() {
        let row = "| `P7S` | `P7S-T001` | none yet |\n";
        let entries = "- One.\n- Two.\n- Three.\n";
        let list = todo(&format!("{CRL_ROW}{TSA_ROW}{row}"), entries);
        let lines = (1..=40).map(|n| format!("// {n:02}\n"));
        let long: String = lines.collect();
        let moved = "engine/src/moved.rs";
        for (name, line, near) in [("far", "// 20", false), ("near", "// 03", true)] {
            for with_row in [true, false] {
                // Main holds the long file before the commit.
                let name = format!("moved-{name}-{with_row}");
                let mut rebase = Rebase::new(&name, &[(CODE, &long)]);
                rebase.resolve(&[]);
                let main = ["update-ref", "refs/heads/main", "origin/main"];
                rebase.branch.git(&main);
                rebase.old = rebase.branch.git(&["rev-parse", "HEAD"]);
                rebase.amend_old("docs/tasks/crl-t001.md", &scope_document(None));
                rebase.branch.git(&["mv", CODE, moved]);
                rebase.amend_old(moved, &long.replace("// 05", "// ab"));
                let mains = long.replace(line, "// cd");
                let mut files = vec![(CODE, mains.as_str())];
                if with_row {
                    files.push(("TODO.md", &list));
                }
                rebase.branch.main_moves_in(&files);
                rebase.branch.git(&["fetch", "-q", "origin", "main"]);
                rebase.resolve(&[]);
                if near {
                    rebase.needs_a_round("", "the high-risk commit's patch changed");
                    continue;
                }
                let printed = rebase.says("", "## Outcome\nOne read.\n");
                assert!(!printed.contains("round is due"), "{printed}");
                assert_eq!(printed.contains(FOUND_NONE), with_row, "{printed}");
            }
        }
    }

    /// With no conflict either, a class that the rebase changed is a reason,
    /// from low to high and from high to low.
    #[test]
    fn a_risk_class_changed_without_a_conflict_gives_a_reason() {
        let mut rebase = Rebase::new("class-clean", &[("moved.md", "moved\n")]);
        let path = "docs/tasks/crl-t001.md";
        let (low, high) = (scope_document(LOW), scope_document(None));
        for (old, new, was, is) in [(&low, &high, "low", "high"), (&high, &low, "high", "low")] {
            rebase.amend_old(path, old);
            rebase.resolve(&[(path, new)]);
            let because = format!("{} was {was}, the commit is {is}", rebase.old);
            rebase.needs_a_round("", &format!("the risk class changed: {because}"));
        }
    }

    /// The new task's ID in product code, a test's file and its name, and a
    /// symbolic link: no reason where each has the new number, and one where
    /// one was left or its code changed beside it.
    #[test]
    fn a_task_renumbered_in_code_is_compared() {
        let mut rebase = Rebase::taken("high-renumbered", "A note.\n");
        rebase.high("// CRL-T005, not CRL-T0051");
        rebase.amend_old("tests/cli/crl-t005.rs", "// crl-t005\n");
        let branch = &rebase.branch;
        let link = |id: &str| {
            let path = branch.work.join("docs/ours.md");
            std::os::unix::fs::symlink(format!("tasks/{id}.md"), path).unwrap();
        };
        link("crl-t005");
        branch.git(&["add", "-A"]);
        branch.git(&["commit", "-q", "--amend", "--no-edit"]);
        rebase.old = branch.git(&["rev-parse", "HEAD"]);
        let head = |code: &str, test: &str, id: &str| {
            rebase.renumber(&|| {
                branch.file(CODE, &ROWS.replace("// 5", code));
                branch.file(test, "// crl-t006\n");
                link(id);
            });
        };
        let (code, test) = ("// CRL-T006, not CRL-T0051", "tests/cli/crl-t006.rs");
        head(code, test, "crl-t006");
        let printed = rebase.says(PAIR, "## Outcome\nOne read.\n");
        assert!(printed.contains(FOUND_NONE), "{printed}");
        let old = "tests/cli/crl-t005.rs";
        for (path, code, test, id) in [
            (CODE, "// CRL-T005, not CRL-T0051", test, "crl-t006"),
            (CODE, "ours(); // CRL-T006, not CRL-T0051", test, "crl-t006"),
            (old, code, old, "crl-t006"),
            ("docs/ours.md", code, test, "crl-t005"),
        ] {
            head(code, test, id);
            rebase.needs_a_round(PAIR, &format!("{path} was in conflict or is not"));
        }
    }

    /// The class that the rebase changed, by the scope or by a path that main
    /// has taken since, or that could not be read of the old commit.
    #[test]
    fn a_changed_risk_class_gives_a_reason() {
        let main = changelog(&format!("{FIRST}{MAINS}"));
        let good = changelog(&format!("{FIRST}{MAINS}{OURS}"));
        let mains = [("CHANGELOG.md", main.as_str()), ("scripts/a.sh", "true\n")];
        let mut rebase = Rebase::new("list-high", &mains);
        let changed = |rebase: &Rebase, was: &str, is: &str| {
            format!(
                "the risk class changed: {} was {was}, the commit is {is}",
                rebase.old
            )
        };
        let high = scope_document(None);
        rebase.resolve(&[("CHANGELOG.md", &good), ("docs/tasks/crl-t001.md", &high)]);
        rebase.needs_a_round("", &changed(&rebase, "low", "high"));
        let plain = rebase.old.clone();
        rebase.amend_old("docs/tasks/crl-t001.md", &high);
        let low = scope_document(LOW);
        rebase.resolve(&[("CHANGELOG.md", &good), ("docs/tasks/crl-t001.md", &low)]);
        rebase.needs_a_round("", &changed(&rebase, "high", "low"));
        rebase.old = plain;
        rebase.amend_old("scripts/a.sh", "true\n");
        rebase.resolve(&[("CHANGELOG.md", &good)]);
        rebase.needs_a_round("", &changed(&rebase, "high", "low"));
        // A git that does not list what the old commit changes.
        let mut rebase = Rebase::new("high-unread", &[("CHANGELOG.md", &main)]);
        rebase.high("ours();");
        rebase.resolve(&[("CHANGELOG.md", &good)]);
        rebase.gives_no_reason("CHANGELOG.md");
        let git = rebase.branch.top.join("bin/git");
        write(
            &git,
            "#!/bin/sh\ncase \"$*\" in 'diff --raw '*'~ '*) exit 129 ;; esac\n\
             PATH=\"${PATH#*:}\" exec git \"$@\"\n",
        );
        std::fs::set_permissions(&git, std::fs::Permissions::from_mode(0o755)).unwrap();
        let bin = git.parent().unwrap().display();
        let path = format!("{bin}:{}", std::env::var("PATH").unwrap());
        let (code, printed) = rebase.run(&[("PATH", &path)]);
        let unread = changed(&rebase, "not read", "high");
        assert!(printed.contains(&unread), "{printed}");
        passes((code, printed));
    }

    /// The same once the commit deletes the task's document: what the old head
    /// was, its own message says, and none is high. The description, edited to
    /// say low with the new message, does not change it.
    #[test]
    fn an_old_heads_class_is_not_read_from_the_description() {
        let main = changelog(&format!("{FIRST}{MAINS}"));
        let good = changelog(&format!("{FIRST}{MAINS}{OURS}"));
        let mut rebase = Rebase::new("list-edited", &[("CHANGELOG.md", &main)]);
        let plain = rebase.old.clone();
        let message = |risk: &str| format!("{}{risk}", Rebase::message("CRL-T005"));
        let low = scope_description("low");
        for (was, due) in [("Risk: high\n", true), ("", true), ("Risk: low\n", false)] {
            let branch = &rebase.branch;
            branch.git(&["checkout", "-q", "-B", "a-task", &plain]);
            branch.amend_without("docs/tasks/crl-t001.md");
            branch.commit_message(&message(was));
            rebase.old = rebase.branch.git(&["rev-parse", "HEAD"]);
            rebase.resolve(&[("CHANGELOG.md", &good)]);
            rebase.branch.commit_message(&message("Risk: low\n"));
            let printed = rebase.says("", &low);
            assert_eq!(
                printed.contains(&format!("{} was high, the commit is low", rebase.old)),
                due,
                "{was}: {printed}"
            );
            assert_eq!(printed.contains("round is due"), due, "{was}: {printed}");
        }
    }

    /// No setting, attribute or variable of the caller's has git merge a text
    /// that the rebase stopped at, nor an attribute the commit adds.
    #[test]
    fn the_callers_git_does_not_decide_the_merge() {
        let mut rebase = Rebase::new("list-caller", &[("notes.md", "Main's note.\n")]);
        let union = "notes.md merge=union\n";
        let merged = ("notes.md", "Main's note.\nA note.\n");
        let because = "notes.md was in conflict or is not as git merges it";
        rebase.resolve(&[merged]);
        rebase.needs_a_round("", because);
        let own = rebase.branch.top.join("attributes");
        write(&own, union);
        for (name, value) in [
            ("merge.default", "union"),
            ("core.attributesFile", own.to_str().unwrap()),
        ] {
            rebase.branch.git(&["config", name, value]);
            rebase.needs_a_round("", because);
            rebase.branch.git(&["config", "--unset", name]);
        }
        for variables in [
            &[
                ("GIT_CONFIG_COUNT", "1"),
                ("GIT_CONFIG_KEY_0", "merge.default"),
                ("GIT_CONFIG_VALUE_0", "union"),
            ][..],
            &[("GIT_LITERAL_PATHSPECS", "1")],
        ] {
            let (_, printed) = rebase.run(variables);
            assert!(printed.contains(because), "{printed}");
        }
        for path in [".git/info/attributes", ".gitattributes"] {
            let file = rebase.branch.work.join(path);
            let kept = std::fs::read(&file).ok();
            write(&file, union);
            rebase.needs_a_round("", because);
            match kept {
                Some(text) => std::fs::write(&file, text).unwrap(),
                None => std::fs::remove_file(&file).unwrap(),
            }
        }
        rebase.amend_old(".gitattributes", union);
        rebase.resolve(&[merged]);
        rebase.needs_a_round("", because);
    }

    /// What git makes for the check stays outside the repository.
    #[test]
    fn the_repository_gets_no_object() {
        let rebase = Rebase::taken("list-objects", "A note.\n");
        rebase.renumber(&|| {});
        let state = || {
            let git = |arguments: &[&str]| rebase.branch.git(arguments);
            [
                git(&["count-objects", "-v"]),
                git(&["for-each-ref"]),
                git(&["status", "--porcelain"]),
            ]
        };
        let before = state();
        let printed = rebase.says(PAIR, "## Outcome\nOne read.\n");
        assert!(printed.contains(FOUND_NONE), "{printed}");
        assert_eq!(state(), before);
    }

    /// Where git or a tool gives no answer to any question of the check, or
    /// its directory takes no file, that is a reason and no pass.
    #[test]
    fn a_tool_that_fails_gives_a_reason() {
        let mut rebase = Rebase::taken("list-tools", "A note.\n");
        rebase.high("ours();");
        rebase.renumber(&|| {});
        let branch = &rebase.branch;
        let file = branch.top.join("description.md");
        std::fs::write(&file, "## Outcome\nOne read.\n").unwrap();
        let description = file.to_str().unwrap();
        // Puts a tool that is this script before the others.
        let stand_in = |tool: &str, name: &str, script: &str| {
            let bin = branch.top.join(name);
            write(&bin.join(tool), script);
            let mode = std::fs::Permissions::from_mode(0o755);
            std::fs::set_permissions(bin.join(tool), mode).unwrap();
            format!("{}:{}", bin.display(), std::env::var("PATH").unwrap())
        };
        let run = |path: &str| {
            rebase.run(&[
                ("PR_CHECK_RENUMBERED", PAIR),
                ("PR_CHECK_DESCRIPTION", description),
                ("PATH", path),
            ])
        };
        // Each call, by what stands in its arguments, gives no answer. The
        // first stops none, and shows that each has the system's settings and
        // attributes off.
        let cases = [
            ("git", "no-such-command"),
            ("git", "*'init '*"),
            ("git", "*'merge-tree '*"),
            ("git", "*pr-check*'diff --name-only '*"),
            ("git", "*pr-check*'diff --text '*-U99*"),
            ("git", "*pr-check*'--no-renames '[0-9a-f]*"),
            ("git", "*pr-check*'--no-renames -U3 '*"),
            ("git", "*'patch-id '*"),
            ("git", "*pr-check*'ls-tree --name-only'*"),
            ("git", "*pr-check*'ls-tree '*literal*"),
            ("git", "*'cat-file '*"),
            ("git", "*pr-check*'log '*"),
            ("git", "*'read-tree '*"),
            ("git", "*'update-index '*"),
            ("git", "*'hash-object '*"),
            ("git", "*'write-tree'*"),
            ("git", "*'commit-tree '*"),
            ("awk", "*want=items*"),
            ("awk", "*want=rest*"),
            ("comm", "*"),
            ("sort", "*"),
            ("sed", "*CRL-T005*"),
            ("sed", "1d"),
            ("sed", "'-nE '*"),
            ("sed", "*'{3}//g'"),
            ("grep", "*CHANGELOG*"),
            ("grep", "'-oiE '*"),
        ];
        let mut paths = Vec::new();
        for (at, (tool, pattern)) in cases.into_iter().enumerate() {
            let script = format!(
                "#!/bin/sh\ncase \"$*\" in {pattern}) exit 129 ;; esac\n\
                 [ -z \"$GIT_DIR\" ] || [ \"$GIT_CONFIG_NOSYSTEM$GIT_ATTR_NOSYSTEM\" = 11 ] || exit 129\n\
                 PATH=\"${{PATH#*:}}\" exec {tool} \"$@\"\n"
            );
            paths.push(stand_in(tool, &format!("bin-{at}"), &script));
        }
        // A clone with no tree of the old commit, which git's merge takes for
        // an empty one and calls no conflict.
        let bare = branch.top.join("an-owner/a-name.git");
        branch.git_in(&bare, &["config", "uploadpack.allowFilter", "true"]);
        branch.git(&["push", "-q", "origin", "a-task"]);
        branch.git(&[
            "push",
            "-q",
            "origin",
            &format!("{}:refs/heads/old", rebase.old),
        ]);
        let from = format!("file://{}", bare.display());
        let clone = [
            "clone",
            "-q",
            "--filter=tree:0",
            "-b",
            "a-task",
            &from,
            "partial",
        ];
        branch.git_in(&branch.top, &clone);
        let partial = Rebase {
            branch: Branch {
                top: branch.top.clone(),
                work: branch.top.join("partial"),
            },
            old: rebase.old.clone(),
        };
        let given = [
            ("PR_CHECK_RENUMBERED", ""),
            ("PR_CHECK_DESCRIPTION", description),
        ];
        gives_no_answer(&partial.run(&given).1);
        // The directory that no file can be written in.
        let none = stand_in("mktemp", "no-directory", "#!/bin/sh\necho /dev/null/none\n");
        gives_no_answer(&run(&none).1);
        std::thread::scope(|scope| {
            for ((tool, pattern), path) in cases.into_iter().zip(&paths) {
                let run = &run;
                scope.spawn(move || {
                    let (code, printed) = run(path);
                    if pattern == "no-such-command" {
                        assert!(printed.contains(FOUND_NONE), "{printed}");
                        passes((code, printed));
                    } else {
                        assert_eq!(code, Some(3), "{tool} {pattern}: {printed}");
                        gives_no_answer(&printed);
                    }
                });
            }
        });
    }

    #[track_caller]
    fn gives_no_answer(printed: &str) {
        assert!(
            printed.contains("NOT CHECKED: the rebase from")
                && printed.contains("round is due: a check above failed or could not run")
                && !printed.contains("found no reason"),
            "{printed}"
        );
    }

    /// A failure of any other check, or one that could not run, is a reason.
    #[test]
    fn a_rebase_beside_a_failure_gives_a_reason() {
        let main = changelog(&format!("{FIRST}{MAINS}"));
        let rebase = Rebase::new("list-failure", &[("CHANGELOG.md", &main)]);
        let good = changelog(&format!("{FIRST}{MAINS}{OURS}"));
        rebase.resolve(&[("CHANGELOG.md", &good)]);
        // Not asked, nothing is said of a rebase.
        let (code, printed) = rebase.branch.check();
        assert!(!printed.contains("rebase:"), "{printed}");
        passes((code, printed));
        // The pull request that gh cannot read.
        let from = [("PR_CHECK_REBASED_FROM", Path::new(&rebase.old))];
        let (code, printed) = rebase.branch.check_with("#!/bin/sh\nexit 1\n", &from);
        assert_eq!(code, Some(3), "{printed}");
        let because = "round is due: a check above failed or could not run";
        assert!(printed.contains(because), "{printed}");
        // That is not read as the old commit's class.
        assert!(!printed.contains("risk class changed"), "{printed}");
        rebase
            .branch
            .git(&["commit", "-q", "--allow-empty", "-m", SUBJECT]);
        let (code, printed) = rebase.run(&[]);
        assert!(printed.contains(because), "{printed}");
        fails((code, printed), "2 commits");
    }

    /// The head named must be here and one commit on an older main, a pair
    /// must be one, and a description not read is no pass. A rebase with no
    /// conflict is not what the check is for, and it says so.
    #[test]
    fn a_rebase_the_check_is_not_for_gives_no_verdict() {
        let rebase = Rebase::new("list-unread", &[("moved.md", "moved\n")]);
        let branch = &rebase.branch;
        rebase.needs_a_round("", "it is no rebase onto a later main");
        rebase.resolve(&[]);
        let printed = rebase.says("", "");
        assert!(
            printed.contains("rebase: git reports no conflict between ")
                && !printed.contains("found no reason")
                && !printed.contains("round is due"),
            "{printed}"
        );
        // Nor does it look at what else changed then.
        rebase.resolve(&[("notes.md", "Another.\n")]);
        let printed = rebase.says("", "");
        assert!(printed.contains("reports no conflict"), "{printed}");
        assert!(!printed.contains("round is due"), "{printed}");
        rebase.resolve(&[]);
        // Put back on the older main.
        let rebased = branch.git(&["rev-parse", "HEAD"]);
        branch.git(&["checkout", "-q", "-B", "a-task", &rebase.old]);
        let from = [("PR_CHECK_REBASED_FROM", Path::new(&rebased))];
        let (_, back) = branch.check_with("#!/bin/sh\nexit 0\n", &from);
        assert!(back.contains("it is no rebase onto a later"), "{back}");
        rebase.resolve(&[]);
        let unknown = "0123456789012345678901234567890123456789";
        let from = [("PR_CHECK_REBASED_FROM", Path::new(unknown))];
        fails(
            branch.check_with("#!/bin/sh\nexit 0\n", &from),
            "PR_CHECK_REBASED_FROM names no commit here",
        );
        for pair in [
            "CRL-T005",
            "CRL-T005=TSA-T006",
            "crl-t005=crl-t006",
            "CRL-T005=CRL-T006,",
            "CRL-T005=CRL-T006 CRL-T004=CRL-T006",
            "CRL-T005=CRL-T006 CRL-T005=CRL-T007",
            ".CRL-T005=CRL-T006",
        ] {
            let (code, printed) = rebase.run(&[("PR_CHECK_RENUMBERED", pair)]);
            assert!(printed.contains("round is due"), "{printed}");
            fails((code, printed), "PR_CHECK_RENUMBERED holds");
        }
        // Two commits before the rebase.
        branch.git(&["checkout", "-q", "--detach", &rebase.old]);
        branch.git(&["commit", "-q", "--allow-empty", "-m", "a second"]);
        let two = branch.git(&["rev-parse", "HEAD"]);
        branch.git(&["checkout", "-q", "a-task"]);
        let from = [("PR_CHECK_REBASED_FROM", Path::new(&two))];
        let (code, printed) = branch.check_with("#!/bin/sh\nexit 0\n", &from);
        assert!(printed.contains("was not one commit on main"), "{printed}");
        passes((code, printed));
        // No description, with a renumbering.
        let rebase = Rebase::taken("list-undescribed", "A note.\n");
        rebase.renumber(&|| {});
        let (code, printed) = rebase.run(&[("PR_CHECK_RENUMBERED", PAIR)]);
        assert_eq!(code, Some(3), "{printed}");
        assert!(
            printed.contains("NOT CHECKED: the description") && printed.contains("round is due"),
            "{printed}"
        );
    }

    /// DOC-T057: once a pull request is open, one line in the changelog ends
    /// with its number, under the group of its title's type, with its scope.
    #[test]
    fn the_pull_request_has_one_changelog_line_in_its_group() {
        let groups = |features: &str, fixes: &str, others: &str| {
            changelog(&format!(
                "### Features\n\n{features}\n### Fixes\n\n{fixes}\n### Others\n\n{others}"
            ))
        };
        let own = "- **crl:** read the list once (#7)\n";
        let bare = "- read the list once (#7)\n";
        let other = "- another (#17)\n- of (#7) in it (#8)\n";
        let branch = Branch::based("own-line");
        branch.git(&["checkout", "-q", "main"]);
        branch.file("CHANGELOG.md", &groups("", other, ""));
        branch.git(&["add", "-A"]);
        branch.git(&["commit", "-q", "-m", "a changelog"]);
        branch.git(&["push", "-q", "origin", "main"]);
        branch.git(&["checkout", "-q", "-B", "a-task", "main"]);
        let branch = Branch::of_documents_on(branch, LOW);
        let body = "## Outcome\nOne read, not two.\n";
        let missing = "CHANGELOG.md has no line that ends with (#7)";
        fails(branch.check_pull(SUBJECT, body), missing);
        // A branch with no pull request has no number yet.
        passes(branch.check());
        branch.amend_with("CHANGELOG.md", &groups("", &format!("{own}{other}"), ""));
        passes(branch.check_pull(SUBJECT, body));
        let elsewhere = "does not have one line that ends with (#7) under";
        // Each place is named, joined by a command that macOS runs otherwise.
        for (text, places) in [
            (groups(own, other, ""), "### Features"),
            (groups("", other, own), "### Others"),
            (
                groups("", &format!("{own}{own}"), ""),
                "### Fixes,### Fixes",
            ),
            (groups(own, own, ""), "### Features,### Fixes"),
            (
                groups("", "- **tsa:** read the list once (#7)\n", ""),
                "### Fixes with another scope",
            ),
            (
                groups("", "- read the list once (#7)\n", ""),
                "### Fixes with another scope",
            ),
        ] {
            branch.amend_with("CHANGELOG.md", &text);
            let (status, printed) = branch.check_pull(SUBJECT, body);
            assert!(
                printed.contains(&format!("but under: {places}\n")),
                "{printed}"
            );
            fails((status, printed), elsewhere);
        }
        // The group of each other type, and of a title with no scope.
        for (subject, text) in [
            (
                "feat(crl): CRL-T001 read the list once",
                groups(own, other, ""),
            ),
            (
                "docs(crl): CRL-T001 read the list once",
                groups("", other, own),
            ),
            ("build: read the list once", groups("", other, bare)),
            ("fix: read the list once", groups("", bare, other)),
            ("feat: read the list once", groups(bare, "", other)),
        ] {
            branch.amend_with("CHANGELOG.md", &text);
            branch.commit_message(&format!("{subject}\n\nOne read, not two.\n"));
            passes(branch.check_pull(subject, body));
        }
        // The last title has no scope, and the line may not give one.
        branch.amend_with("CHANGELOG.md", &groups(own, "", other));
        fails(
            branch.check_pull("feat: read the list once", body),
            elsewhere,
        );
    }

    /// BUILD-T034: `CHANGELOG.md` merges by union, so a rebase past a release
    /// leaves the commit's entry under it with no conflict.
    #[test]
    fn an_entry_a_rebase_leaves_under_a_release_fails() {
        let released = |unreleased: &str, entries: &str| {
            changelog(&format!("{unreleased}\n## 0.2.0\n\n{entries}"))
        };
        let main = released("", FIRST);
        let mut rebase = Rebase::new("union-release", &[("CHANGELOG.md", &main)]);
        rebase.amend_old("CHANGELOG.md", &changelog(&format!("{OURS}{FIRST}")));
        rebase.resolve(&[]);
        let merged = std::fs::read_to_string(rebase.branch.work.join("CHANGELOG.md")).unwrap();
        assert_eq!(merged, released("", &format!("{OURS}{FIRST}")));
        fails(
            rebase.branch.check(),
            "CHANGELOG.md has more entries under \"## 0.2.0\" than main",
        );
        rebase.resolve(&[("CHANGELOG.md", &released(OURS, FIRST))]);
        passes(rebase.branch.check());
        // An entry of a release may be corrected, and a commit may release.
        rebase.resolve(&[("CHANGELOG.md", &released(OURS, "- First.\n"))]);
        passes(rebase.branch.check());
        let dated = released(OURS, FIRST).replace("## 0.2.0", "## 0.2.0 (dated)");
        rebase.resolve(&[("CHANGELOG.md", &dated)]);
        passes(rebase.branch.check());
        let next = released(&format!("\n## 0.3.0\n\n{OURS}"), FIRST);
        rebase.resolve(&[("CHANGELOG.md", &next)]);
        passes(rebase.branch.check());
    }

    /// The other way round: the commit releases, and the rebase leaves the
    /// entry main added since under "Unreleased", though the release holds it.
    #[test]
    fn a_release_that_leaves_out_an_entry_of_main_fails() {
        let main = changelog(&format!("{MAINS}{FIRST}"));
        let mut rebase = Rebase::new("union-releases", &[("CHANGELOG.md", &main)]);
        let release = |entries: &str| changelog(&format!("\n## 0.2.0\n\n{entries}"));
        rebase.amend_old("CHANGELOG.md", &release(FIRST));
        rebase.resolve(&[]);
        fails(
            rebase.branch.check(),
            "CHANGELOG.md gains a release and has entries under \"## Unreleased\"",
        );
        rebase.resolve(&[("CHANGELOG.md", &release(&format!("{MAINS}{FIRST}")))]);
        passes(rebase.branch.check());
        // More entries than a pipe holds, so that a reader that stops at the
        // first one would end the writer, and with it the check.
        let many: String = (0..10_000).map(|n| format!("- Entry {n}.\n")).collect();
        let main = changelog(&format!("{many}{FIRST}"));
        let rebase = Rebase::new("union-long", &[("CHANGELOG.md", &main)]);
        let left = changelog(&format!("{many}\n## 0.2.0\n\n{FIRST}"));
        rebase.resolve(&[("CHANGELOG.md", &left)]);
        fails(rebase.branch.check(), "CHANGELOG.md gains a release");
    }

    /// The commit rewords an entry beside one main adds, and the rebase brings
    /// its old line back. No check can tell; what the commit changes is
    /// printed, and the old line is not among what it takes out.
    #[test]
    fn what_the_commit_changes_in_the_changelog_is_printed() {
        let one = "- A line.\n";
        let mut rebase = Rebase::new("union-own", &[("CHANGELOG.md", &changelog(one))]);
        let branch = &rebase.branch;
        branch.git(&["checkout", "-q", "-B", "a-task", "origin/main"]);
        branch.git(&["commit", "-q", "--allow-empty", "-m", SUBJECT]);
        rebase.old = branch.git(&["rev-parse", "HEAD"]);
        rebase.amend_old("CHANGELOG.md", &changelog("- A better line.\n"));
        let says = "read what the commit changes in CHANGELOG.md, which merges by union:\n";
        let (_, printed) = rebase.branch.check();
        let both = format!("{says}-- A line.\n+- A better line.\n");
        assert!(printed.contains(&both), "{printed}");
        // Whatever the caller's git prints.
        for (key, value) in [("color.ui", "always"), ("diff.external", "true")] {
            rebase.branch.git(&["config", key, value]);
            let (_, printed) = rebase.branch.check();
            assert!(printed.contains(&both), "{key}: {printed}");
            rebase.branch.git(&["config", "--unset", key]);
        }
        let branch = &rebase.branch;
        branch.git(&["branch", "-q", "-f", "main", "origin/main"]);
        branch.main_moves("CHANGELOG.md", &changelog(&format!("{MAINS}{one}")));
        branch.git(&["fetch", "-q", "origin", "main"]);
        rebase.resolve(&[]);
        let (_, printed) = rebase.branch.check();
        let changelog = rebase.branch.text("CHANGELOG.md");
        assert!(changelog.contains(one), "{changelog}");
        assert!(printed.contains(says), "{printed}");
        assert!(printed.contains("\n+- A better line.\n"), "{printed}");
        assert!(!printed.contains("\n-- A line.\n"), "{printed}");
    }

    /// The same merge keeps an entry beside the commit's that main took out or
    /// reworded. A commit may bring one back, so it is said and fails nothing.
    #[test]
    fn an_entry_main_took_out_is_named() {
        let named = "main had this changelog entry and took it out or reworded it: ";
        // More than one argument of a command holds (128 KiB on Linux).
        let many: String = (0..10_000).map(|n| format!("- Entry {n}.\n")).collect();
        assert!(many.len() > 128 * 1024);
        for (name, now) in [
            ("union-out", ""),
            ("union-reworded", MAINS),
            ("union-out-long", &many),
        ] {
            let main = changelog(now);
            let mut rebase = Rebase::new(name, &[("CHANGELOG.md", &main)]);
            rebase.amend_old("CHANGELOG.md", &changelog(&format!("{OURS}{FIRST}")));
            rebase.resolve(&[]);
            let (code, printed) = rebase.branch.check();
            assert!(
                printed.contains(&format!("{named}- First, in\n")),
                "{printed}"
            );
            assert_eq!(printed.matches(named).count(), 1, "{printed}");
            passes((code, printed));
            rebase.resolve(&[("CHANGELOG.md", &changelog(&format!("{now}{OURS}")))]);
            let (code, printed) = rebase.branch.check();
            assert!(!printed.contains(named), "{printed}");
            passes((code, printed));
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

        fn text(&self, path: &str) -> String {
            std::fs::read_to_string(self.work.join(path)).unwrap()
        }
    }

    /// BUILD-T034: the script renames the new task before the rebase, which
    /// then has no conflict but the lists', and the check of a list-only
    /// rebase finds no reason for a round. Main's task stays main's.
    #[test]
    fn a_task_the_script_renames_gives_no_reason() {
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
        let printed = rebase.says(PAIR, "## Outcome\nOne read.\n");
        assert!(printed.contains(FOUND_NONE), "{printed}");
        assert!(!printed.contains("round is due"), "{printed}");
        assert_eq!(branch.text("docs/tasks/crl-t005.md"), "# CRL-T005 Main's\n");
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
        write(&hook, "#!/bin/sh\nexit 1\n");
        std::fs::set_permissions(&hook, std::fs::Permissions::from_mode(0o755)).unwrap();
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
