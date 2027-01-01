//! BUILD-T070: `scripts/merge-check.sh` runs the repository checks on the head
//! merged with the main that is there now. Each test builds a repository of
//! its own, with a bare `origin`, and stands a script in for cargo.

#![cfg(unix)]

use std::{path::PathBuf, process::Command};

use crate::tasks::{read, root, scratch_path};

/// A clone on a branch of one commit past the main it left.
struct Clone {
    top: PathBuf,
}

impl Drop for Clone {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.top);
    }
}

/// Git with no configuration of the developer's: no signing, no hooks.
fn isolate(command: &mut Command) -> &mut Command {
    command
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_INDEX_FILE")
}

impl Clone {
    fn new(name: &str) -> Self {
        let top = scratch_path(&format!("merge-check-{name}"));
        std::fs::create_dir_all(top.join("work")).unwrap();
        let clone = Clone { top };
        clone.git(&["init", "-q", "--bare", "../origin.git"]);
        clone.git(&["init", "-q"]);
        clone.git(&["checkout", "-q", "-b", "main"]);
        clone.git(&["remote", "add", "origin", "../origin.git"]);
        clone.commit(".gitignore", "/target\n");
        clone.commit("both", "a\nb\nc\nd\ne\n");
        clone.git(&["push", "-q", "origin", "main"]);
        clone.git(&["checkout", "-q", "-b", "a-task"]);
        clone.commit("ours", "ours\n");
        clone
    }

    fn git(&self, arguments: &[&str]) -> String {
        let output = isolate(Command::new("git").args([
            "-c",
            "user.name=a",
            "-c",
            "user.email=a@example.invalid",
        ]))
        .args(arguments)
        .current_dir(self.top.join("work"))
        .output()
        .expect("git runs");
        let said = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "git {arguments:?}: {said}");
        String::from_utf8(output.stdout).unwrap().trim().to_owned()
    }

    fn commit(&self, path: &str, text: &str) {
        std::fs::write(self.top.join("work").join(path), text).unwrap();
        self.git(&["add", "-A"]);
        self.git(&["commit", "-q", "-m", path]);
    }

    /// Main moves at `origin` by a commit that writes this file, and the
    /// clone has not fetched it.
    fn main_moves(&self, path: &str, text: &str) {
        self.git(&["checkout", "-q", "main"]);
        self.commit(path, text);
        self.git(&["push", "-q", "origin", "main"]);
        self.git(&["update-ref", "refs/remotes/origin/main", "main~1"]);
        self.git(&["checkout", "-q", "a-task"]);
    }

    /// The script, with this shell text as cargo: its exit code, what it
    /// printed, and the arguments and build directory cargo was given, if it
    /// ran. The checkout is as it was, and no worktree is left.
    fn check(&self, cargo: &str) -> (Option<i32>, String, Option<String>) {
        let (stand_in, asked) = (self.top.join("cargo"), self.top.join("asked"));
        let text = format!(
            "#!/bin/sh\necho \"$* in $CARGO_BUILD_BUILD_DIR$CARGO_TARGET_DIR.\" >'{}'\n{cargo}\n",
            asked.display()
        );
        crate::stand_in(&stand_in, &text);
        let _ = std::fs::remove_file(&asked);
        let state = || {
            let branch = self.git(&["symbolic-ref", "HEAD"]);
            let head = self.git(&["rev-parse", "HEAD"]);
            branch + &head + &self.git(&["status", "--porcelain"])
        };
        let before = state();
        let output = isolate(Command::new("bash").arg(root().join("scripts/merge-check.sh")))
            .current_dir(self.top.join("work"))
            .env("CARGO", &stand_in)
            .env_remove("CARGO_TARGET_DIR")
            .env_remove("CARGO_BUILD_BUILD_DIR")
            .output()
            .expect("bash runs");
        assert_eq!(state(), before);
        assert_eq!(self.git(&["worktree", "list"]).lines().count(), 1);
        let printed =
            String::from_utf8_lossy(&output.stdout) + String::from_utf8_lossy(&output.stderr);
        let asked = std::fs::read_to_string(asked).ok();
        (output.status.code(), printed.into_owned(), asked)
    }
}

/// Cargo runs the repository checks in a tree that holds both sides, with a
/// build directory that is not the checkout's, and its answer is the script's.
#[test]
fn the_checks_run_on_the_head_merged_with_current_main() {
    let clone = Clone::new("both");
    clone.main_moves("theirs", "theirs\n");
    // A clone of one branch keeps no main.
    let refs = "+refs/heads/a-task:refs/remotes/origin/a-task";
    clone.git(&["config", "remote.origin.fetch", refs]);
    // A hook of the developer's has no say.
    let hook = clone.top.join("work/.git/hooks/post-checkout");
    std::fs::create_dir_all(hook.parent().unwrap()).unwrap();
    crate::stand_in(&hook, "#!/bin/sh\nexit 1\n");

    let both = "[ -e ours ] && [ -e theirs ]";
    let (code, printed, asked) = clone.check(both);
    assert_eq!(code, Some(0), "{printed}");
    let asked = asked.expect("cargo ran");
    assert!(asked.starts_with("test "), "{asked}");
    assert!(asked.contains(" --locked "), "{asked}");
    assert!(asked.contains("opt-level=0 "), "{asked}");
    // Both as arguments: a variable would reach each cargo the tests start.
    let own = " --no-fail-fast --target-dir ../build --config build.build-dir='../build' ";
    assert!(asked.contains(own), "{asked}");
    // The run of every case is left out by its name, which must be one.
    let cases = "cli_conforms_to_committed_json_specification";
    let checks = format!(" --test repository --test manifest --test spec -- --skip {cases} in .\n");
    assert!(asked.contains(&checks), "{asked}");
    assert!(read("tests/spec.rs").contains(&format!("\nfn {cases}() {{")));

    let (code, printed, _) = clone.check("echo a_check ... FAILED; exit 101");
    assert_eq!(code, Some(1), "{printed}");
    assert!(printed.contains("a_check ... FAILED"), "{printed}");

    // Cargo that did not run, or was killed, says nothing of the merge.
    for code in ["127", "137"] {
        let (code, printed, _) = clone.check(&format!("exit {code}"));
        assert_eq!(code, Some(2), "{printed}");
    }
}

/// What a run that was stopped leaves: a worktree, one that git still held
/// locked to make it, one whose directory `cargo clean` took, or a directory
/// git knows nothing of.
#[test]
fn what_a_stopped_run_left_is_replaced() {
    let clone = Clone::new("left");
    clone.main_moves("theirs", "theirs\n");
    let tree = clone.top.join("work/target/merge/tree");
    for (known, there) in [
        (&["-q"][..], true),
        (&["-q", "--lock"], true),
        (&["-q", "--lock"], false),
        (&["-q"], false),
        (&[], true),
    ] {
        if !known.is_empty() {
            let at = [tree.to_str().unwrap(), "main~1"];
            clone.git(&[&["worktree", "add"], known, &at].concat());
        }
        if there {
            std::fs::create_dir_all(&tree).unwrap();
            std::fs::write(tree.join("left"), "").unwrap();
        } else {
            std::fs::remove_dir_all(&tree).unwrap();
        }
        let (code, printed, _) = clone.check("[ -e theirs ] && [ ! -e left ]");
        assert_eq!(code, Some(0), "{known:?} {there}: {printed}");
    }
}

/// Its own merge with main is what CI tested.
#[test]
fn a_head_on_current_main_runs_nothing() {
    let clone = Clone::new("on-main");
    let (code, printed, asked) = clone.check("exit 101");
    assert_eq!((code, asked), (Some(0), None), "{printed}");
}

/// The developer's own settings, which would join the two sides, do not hide
/// it.
#[test]
fn a_conflict_fails_and_runs_nothing() {
    let clone = Clone::new("conflict");
    clone.commit("both", "a\nb\nours\nd\ne\n");
    clone.main_moves("both", "a\nb\ntheirs\nd\ne\n");
    let attributes = clone.top.join("attributes");
    std::fs::write(&attributes, "* merge=union\n").unwrap();
    for (key, value) in [
        ("merge.default", "union"),
        ("core.attributesFile", attributes.to_str().unwrap()),
    ] {
        clone.git(&["config", key, value]);
        let (code, printed, asked) = clone.check("exit 0");
        assert_eq!((code, asked), (Some(1), None), "{key}: {printed}");
        assert!(printed.contains("conflict"), "{printed}");
        clone.git(&["config", "--unset", key]);
    }
}

#[test]
fn a_main_not_read_or_moved_meanwhile_is_no_answer() {
    let clone = Clone::new("moved");
    clone.main_moves("theirs", "theirs\n");
    let old = clone.git(&["rev-parse", "main~1"]);
    let origin = clone.top.join("origin.git");
    let moves = format!(
        "git --git-dir='{}' update-ref refs/heads/main {old}",
        origin.display()
    );
    let (code, printed, asked) = clone.check(&moves);
    assert_eq!(code, Some(2), "{printed}");
    assert!(asked.is_some() && printed.contains("moved"), "{printed}");

    std::fs::remove_dir_all(&origin).unwrap();
    let (code, printed, asked) = clone.check("exit 0");
    assert_eq!((code, asked), (Some(2), None), "{printed}");
}

/// The session's commands run it after those that wait, since main moves on
/// meanwhile, and read main's state after it, since it takes a while itself.
/// Whether a release is under way is read last, for the same reason.
#[test]
fn the_merge_commands_run_it_between_the_waits_and_the_squash() {
    let commands = read(".claude/skills/pr-maintenance/commands.md");
    let last = "verdicts <n> && scripts/merge-check.sh &&\n  scripts/ci-state.sh main && no_release && \
                merge_by_squash\n";
    assert!(commands.contains(last));
}

/// `no_release` of the merge commands, as the document has it, with `gh` and
/// `git` replaced: a pull request on an open milestone's release task holds
/// the merge, as does a finished milestone with no tag, until each is gone. What
/// could not be read is no answer.
#[cfg(unix)]
#[test]
fn the_merge_commands_hold_a_merge_while_a_release_is_under_way() {
    let commands = read(".claude/skills/pr-maintenance/commands.md");
    let start = commands.find("no_release() {").unwrap();
    let end = start + commands[start..].find("\n}\n").unwrap() + 3;
    let run = |open: &str, pulls: &str, tags: &str| {
        let script = format!(
            "slug=o/r\n{}\ngh() {{ {pulls}; }}\ngit() {{\n  case \"$*\" in\n    \
             fetch*) fetched=yes ;;\n    ls-remote*) {tags} ;;\n    \
             ls-tree*) printf 'milestones/0.10.0.txt\\nmilestones/0.9.0.txt\\n' ;;\n    \
             *0.10.0.txt) echo 'release CRL-T010' ;;\n    \
             *0.9.0.txt) echo 'release CRL-T009' ;;\n    \
             *TODO.md) echo '- [ ] **{open}** build: Release' ;;\n    \
             *) exit 9 ;;\n  esac\n}}\nno_release\n",
            &commands[start..end]
        );
        let output = std::process::Command::new("bash")
            .args(["-c", &script])
            .output()
            .unwrap();
        output.status.code()
    };
    let (old, both) = (
        "echo 'a refs/tags/v0.9.0'",
        "echo 'a refs/tags/v0.9.0'; echo 'b refs/tags/v0.10.0'",
    );
    let other = "echo 'fix(crl): CRL-T011 read it'";
    assert_eq!(run("CRL-T010", other, old), Some(0));
    assert_eq!(
        run("CRL-T010", "echo 'build(crl): CRL-T010 release it'", old),
        Some(1)
    );
    // Its pull request is merged while this reads: the list is read first.
    let merging = "[ -n \"${fetched:-}\" ] || echo 'build(crl): CRL-T010 release it'";
    assert_eq!(run("CRL-T010", merging, old), Some(1));
    // The release task is merged, and the tag is not there yet; then it is.
    assert_eq!(run("CRL-T011", other, old), Some(1));
    assert_eq!(run("CRL-T011", other, both), Some(0));
    assert_eq!(run("CRL-T010", "return 1", old), Some(2));
    assert_eq!(run("CRL-T010", other, "return 1"), Some(2));
}
