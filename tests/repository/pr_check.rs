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

    impl Branch {
        /// The commit changes product code, so it is high risk.
        fn new(name: &str) -> Self {
            let branch = Branch::based(name);
            branch.file("engine/src/lib.rs", "fn a_test_in_the_tree() { }\n");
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
                "# a comment\nscopes:\n  crl:\n    kind: decision\n  p7s:\n    kind: format\n",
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
            self.git(&["checkout", "-q", "main"]);
            self.file(path, text);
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
                printed.contains("NOT CHECKED: the risk class: git could not list"),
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
