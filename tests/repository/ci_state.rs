//! `scripts/ci-state.sh`, which says whether a commit's CI and main's are
//! green, run with a stand-in for `gh`.

#![cfg(unix)]

use std::process::Command;

use crate::tasks::{read, root, scratch_path};

const COMMIT: &str = "0123456789abcdef0123456789abcdef01234567";

/// Runs the script. Each read of a kind gets the next of its answers, the last
/// again and again; an empty text makes `gh` fail, and a blank line stands for
/// an empty list. `form` names a program in place of the one that compares.
fn answered(name: &str, arguments: &[&str], kinds: &[(&str, &[&str])]) -> (Option<i32>, String) {
    let top = scratch_path(&format!("ci-state-{name}"));
    std::fs::create_dir_all(&top).unwrap();
    for (kind, answers) in kinds {
        for (at, answer) in answers.iter().enumerate() {
            std::fs::write(top.join(format!("{kind}.{}", at + 1)), answer).unwrap();
        }
    }
    let gh = top.join("gh");
    let script = format!(
        r#"#!/bin/sh
cd '{}' || exit 1
case "$2" in
repos/o/r/actions/workflows/ci.yml/runs?head_sha={COMMIT}*) kind=runs ;;
repos/o/r/actions/workflows/ci.yml/runs?branch=main*event=push*) kind=main ;;
repos/o/r/actions/workflows/limbo.yml/runs?branch=main*) kind=limbo ;;
repos/o/r/actions/workflows/fuzz.yml/runs?branch=main*) kind=fuzz ;;
repos/o/r/actions/workflows/release-please.yml/runs?branch=main*) kind=please ;;
repos/o/r/actions/workflows/pkits.yml/runs?branch=main*) kind=pkits ;;
repos/o/r/commits/{COMMIT}/check-runs*) kind=checks ;;
repos/o/r/pulls/7) kind=pull ;;
repos/o/r/actions/jobs/*/logs) kind=log ;;
*) exit 1 ;;
esac
echo x >>"$kind.read"
at=$(grep -c x "$kind.read")
while [ "$at" -gt 1 ] && [ ! -e "$kind.$at" ]; do at=$((at - 1)); done
[ -s "$kind.$at" ] || exit 1
# GitHub says how many checks there are: a first line in place of the count.
if [ "$kind" = checks ] && ! head -n 1 "$kind.$at" | grep -qx '[0-9][0-9]*'; then
  grep -c . "$kind.$at"
fi
grep . "$kind.$at" || true
"#,
        top.display()
    );
    crate::stand_in(&gh, &script);
    let work = top.join("work");
    let at = work.to_str().unwrap();
    for arguments in [
        &["init", "-q", at][..],
        &["-C", at, "remote", "add", "origin", "https://host/o/r.git"],
    ] {
        let mut git = Command::new("git");
        git.args(arguments).env_remove("GIT_DIR");
        assert!(git.output().unwrap().status.success(), "{arguments:?}");
    }
    // This program, so that no test of it builds another.
    let form = kinds.iter().find(|(kind, _)| *kind == "form").map_or_else(
        || std::env::current_exe().unwrap(),
        |(_, program)| program[0].into(),
    );
    let output = Command::new("bash")
        .arg(root().join("scripts/ci-state.sh"))
        .args(arguments)
        .current_dir(&work)
        .env_remove("GIT_DIR")
        .env("CI_STATE_GH", &gh)
        .env("CI_STATE_PAUSE", "0")
        .env("CI_STATE_FORM", form)
        .output()
        .expect("bash runs");
    let printed = String::from_utf8_lossy(&output.stdout) + String::from_utf8_lossy(&output.stderr);
    let _ = std::fs::remove_dir_all(&top);
    (output.status.code(), printed.into_owned())
}

const GREEN: &str = "7 completed success Lint\n8 completed success x509-limbo\n";

/// A commit, as GitHub's answers have it: each list is what one read after
/// another gets. No answer is an empty text, an empty list a blank line.
struct Commit<'a> {
    /// The runs of `ci.yml` for the commit, and its checks.
    runs: &'a [&'a str],
    checks: &'a [&'a str],
    /// The runs on main of `ci.yml`, `limbo.yml` and `fuzz.yml`.
    main: &'a [&'a str],
    limbo: &'a [&'a str],
    fuzz: &'a [&'a str],
}

/// A newer run on main cancels an older one of its workflow, or takes its
/// place while it waits, and does its work. The check has the name the workflow
/// gives its job.
#[test]
fn a_run_that_a_newer_one_of_its_workflow_replaced_is_no_failure() {
    let own = format!("push completed cancelled {COMMIT} url\n");
    let newer = format!("push queued - fedcba url\n{own}");
    for (kind, file, check) in [
        ("please", "release-please.yml", "Release please"),
        ("pkits", "pkits.yml", "NIST PKITS"),
    ] {
        let workflow = read(&format!(".github/workflows/{file}"));
        assert!(workflow.contains(&format!("    name: {check}\n")));
        for (runs, expected, says) in [
            (
                &newer,
                2,
                format!("a newer run of {file} on main replaced that of {COMMIT}: read fedcba"),
            ),
            (&own, 1, format!("not green: 9 completed cancelled {check}")),
        ] {
            let checks = format!("{GREEN}9 completed cancelled {check}\n");
            let (code, printed) = answered(
                kind,
                &["wait", COMMIT],
                &[
                    ("runs", &["push completed success\n"]),
                    ("checks", &[&checks]),
                    (kind, &[runs]),
                ],
            );
            assert_eq!((code, printed.trim_end()), (Some(expected), says.as_str()));
        }
    }
}

/// The whole of `wait`: what it is, the commit, the exit code and the last
/// line. A line of the runs on main starts with one still queued, then the
/// commit's own.
#[test]
fn the_state_of_a_commit_is_that_of_its_run_and_newest_checks() {
    const PULL: &str = "pull_request completed success\n";
    const PUSH: &str = "push completed success\n";
    const GONE: &str = "push completed cancelled\n";
    const LINT: &str = "7 completed success Lint\n";
    let limbo = "8 completed cancelled x509-limbo\n";
    let fuzz = "9 completed cancelled Fuzz all targets\n";
    let with = |lines: &[&str]| lines.concat();
    let own = format!("push completed cancelled {COMMIT} url\n");
    let newer = with(&["push queued - fedcba url\n", &own]);
    let newer_gone = with(&["push completed cancelled fedcba url\n", &own]);
    let daily = with(&["schedule completed success abcdef url\n", &own]);
    let fork = with(&["pull_request queued - fedcba url\n", &own]);
    let (lint_limbo, lint_fuzz) = (with(&[LINT, limbo]), with(&[LINT, fuzz]));
    let both = with(&[LINT, limbo, fuzz]);
    let part = with(&["101\n", GREEN]);
    let red_part = with(&["101\n", "7 completed failure Lint\n"]);
    let red_limbo = "8 completed failure x509-limbo\n";
    let lint_gone = "7 completed cancelled Lint\n";
    let read = |file: &str, commit: &str| {
        format!("a newer run of {file}.yml on main replaced that of {COMMIT}: read {commit}")
    };
    let (ci, limbo_new) = (read("ci", "fedcba"), read("limbo", "fedcba"));
    let (limbo_daily, fuzz_daily) = (read("limbo", "abcdef"), read("fuzz", "abcdef"));
    let none = format!("no run of ci.yml for {COMMIT} after ten minutes");
    let many = format!("{COMMIT} has more checks than one answer of GitHub holds");
    let over = format!("the checks of {COMMIT} did not finish, or could not be read, in an hour");
    let base = || Commit {
        runs: &[PULL],
        checks: &[GREEN],
        main: &[""],
        limbo: &[""],
        fuzz: &[""],
    };
    let (newer_run, daily_run) = ([&*newer], [&*daily]);
    let on_main = || Commit {
        runs: &[PUSH],
        main: &newer_run,
        limbo: &newer_run,
        fuzz: &daily_run,
        ..base()
    };
    let rows: &[(&str, Commit, i32, &str)] = &[
        // Green, and when it is read.
        ("a pull request", base(), 0, ""),
        ("main", on_main(), 0, ""),
        (
            "run late",
            Commit {
                runs: &["\n", "pull_request queued -\n", PULL],
                ..base()
            },
            0,
            "",
        ),
        (
            "run unread once",
            Commit {
                runs: &["", PULL],
                ..base()
            },
            0,
            "",
        ),
        (
            "checks unread once",
            Commit {
                checks: &["", GREEN],
                ..base()
            },
            0,
            "",
        ),
        (
            "no check yet",
            Commit {
                checks: &["\n", GREEN],
                ..base()
            },
            0,
            "",
        ),
        (
            "check runs",
            Commit {
                checks: &["7 in_progress - Lint\n", GREEN],
                ..base()
            },
            0,
            "",
        ),
        (
            "check queued",
            Commit {
                checks: &["7 queued - Lint\n", GREEN],
                ..base()
            },
            0,
            "",
        ),
        (
            "a daily run beside it",
            Commit {
                runs: &["schedule in_progress -\npush completed success\n"],
                ..on_main()
            },
            0,
            "",
        ),
        (
            "an older run was cancelled",
            Commit {
                runs: &["pull_request completed success\npull_request completed cancelled\n"],
                ..base()
            },
            0,
            "",
        ),
        (
            "a job run again",
            Commit {
                checks: &["7 completed failure Lint\n10 completed success Lint\n"],
                ..base()
            },
            0,
            "",
        ),
        (
            "fuzz runs",
            Commit {
                checks: &["7 completed success Lint\n9 in_progress - Fuzz all targets\n"],
                ..base()
            },
            0,
            "",
        ),
        // No answer.
        (
            "no run",
            Commit {
                runs: &["\n"],
                ..base()
            },
            2,
            &none,
        ),
        (
            "only a daily run",
            Commit {
                runs: &["schedule completed success\n"],
                ..base()
            },
            2,
            &none,
        ),
        (
            "only one by hand",
            Commit {
                runs: &["workflow_dispatch completed success\n"],
                ..base()
            },
            2,
            &none,
        ),
        (
            "in progress",
            Commit {
                runs: &["pull_request in_progress -\n"],
                ..base()
            },
            2,
            &over,
        ),
        (
            "queued again",
            Commit {
                runs: &["pull_request queued -\npull_request completed success\n"],
                ..base()
            },
            2,
            &over,
        ),
        (
            "runs never read",
            Commit {
                runs: &[""],
                ..base()
            },
            2,
            &over,
        ),
        (
            "checks never read",
            Commit {
                checks: &[""],
                ..base()
            },
            2,
            &over,
        ),
        (
            "never a check",
            Commit {
                checks: &["\n"],
                ..base()
            },
            2,
            &over,
        ),
        (
            "over a hundred checks",
            Commit {
                checks: &[&part, GREEN],
                ..base()
            },
            2,
            &many,
        ),
        (
            "over a hundred, one red",
            Commit {
                checks: &[&red_part],
                ..base()
            },
            2,
            &many,
        ),
        // Red, on a pull request.
        (
            "a check failed",
            Commit {
                checks: &["7 completed failure Lint\n8 completed success x509-limbo\n"],
                ..base()
            },
            1,
            "not green: 7 completed failure Lint",
        ),
        (
            "failed when run again",
            Commit {
                checks: &["7 completed success Lint\n10 completed failure Lint\n"],
                ..base()
            },
            1,
            "not green: 10 completed failure Lint",
        ),
        (
            "timed out",
            Commit {
                checks: &["7 completed timed_out Lint\n"],
                ..base()
            },
            1,
            "not green: 7 completed timed_out Lint",
        ),
        (
            "skipped",
            Commit {
                checks: &["7 completed skipped Lint\n"],
                ..base()
            },
            1,
            "not green: 7 completed skipped Lint",
        ),
        (
            "fuzz failed",
            Commit {
                checks: &["9 completed failure Fuzz all targets\n"],
                ..base()
            },
            1,
            "not green: 9 completed failure Fuzz all targets",
        ),
        (
            "failed while another runs",
            Commit {
                checks: &["7 completed failure Lint\n8 queued - x509-limbo\n"],
                ..base()
            },
            1,
            "not green: 7 completed failure Lint",
        ),
        (
            "cancelled",
            Commit {
                checks: &["7 completed cancelled Tests, all\n"],
                ..base()
            },
            1,
            "not green: 7 completed cancelled Tests, all",
        ),
        (
            "limbo cancelled",
            Commit {
                checks: &[&lint_limbo],
                limbo: &[&newer],
                ..base()
            },
            1,
            "not green: 8 completed cancelled x509-limbo",
        ),
        (
            "the run cancelled",
            Commit {
                runs: &["pull_request completed cancelled\n"],
                main: &[&newer],
                ..base()
            },
            1,
            "not green: the run of ci.yml: cancelled",
        ),
        (
            "the run cancelled before its jobs",
            Commit {
                runs: &["pull_request completed cancelled\n"],
                checks: &["\n"],
                ..base()
            },
            1,
            "not green: the run of ci.yml: cancelled",
        ),
        (
            "the run never started",
            Commit {
                runs: &["pull_request completed startup_failure\n"],
                ..base()
            },
            1,
            "not green: the run of ci.yml: startup_failure",
        ),
        (
            "nor had a check",
            Commit {
                runs: &["push completed startup_failure\n"],
                checks: &["\n"],
                ..on_main()
            },
            1,
            "not green: the run of ci.yml: startup_failure",
        ),
        // On main, a newer push replaced the run of ci.yml.
        (
            "replaced",
            Commit {
                runs: &[GONE],
                ..on_main()
            },
            2,
            &ci,
        ),
        (
            "replaced before its jobs",
            Commit {
                runs: &[GONE],
                checks: &["\n"],
                ..on_main()
            },
            2,
            &ci,
        ),
        (
            "replaced, main read late",
            Commit {
                runs: &[GONE],
                main: &["", &newer],
                ..on_main()
            },
            2,
            &ci,
        ),
        (
            "replaced, main never read",
            Commit {
                runs: &[GONE],
                main: &[""],
                ..on_main()
            },
            2,
            &over,
        ),
        (
            "replaced by one cancelled too",
            Commit {
                runs: &[GONE],
                main: &[&newer_gone],
                ..on_main()
            },
            2,
            &ci,
        ),
        (
            "cancelled, none newer",
            Commit {
                runs: &[GONE],
                main: &[&own],
                ..on_main()
            },
            1,
            "not green: the run of ci.yml: cancelled",
        ),
        (
            "cancelled, a fork's newer",
            Commit {
                runs: &[GONE],
                main: &[&fork],
                ..on_main()
            },
            1,
            "not green: the run of ci.yml: cancelled",
        ),
        (
            "cancelled, a daily newer",
            Commit {
                runs: &[GONE],
                main: &[&daily],
                ..on_main()
            },
            1,
            "not green: the run of ci.yml: cancelled",
        ),
        (
            "failed, not replaced",
            Commit {
                runs: &["push completed failure\n"],
                ..on_main()
            },
            1,
            "not green: the run of ci.yml: failure",
        ),
        (
            "replaced, its job with it",
            Commit {
                runs: &[GONE],
                checks: &[lint_gone],
                ..on_main()
            },
            2,
            &ci,
        ),
        (
            "replaced, limbo failed",
            Commit {
                runs: &[GONE],
                checks: &[red_limbo],
                ..on_main()
            },
            1,
            "not green: 8 completed failure x509-limbo",
        ),
        (
            "replaced, a job failed",
            Commit {
                runs: &[GONE],
                checks: &["7 completed failure Lint\n"],
                ..on_main()
            },
            1,
            "not green: 7 completed failure Lint",
        ),
        (
            "replaced, limbo fails later",
            Commit {
                runs: &[GONE],
                checks: &["8 in_progress - x509-limbo\n", red_limbo],
                ..on_main()
            },
            1,
            "not green: 8 completed failure x509-limbo",
        ),
        (
            "replaced, and limbo",
            Commit {
                runs: &[GONE],
                checks: &[limbo],
                ..on_main()
            },
            2,
            &limbo_new,
        ),
        (
            "replaced, limbo stopped",
            Commit {
                runs: &[GONE],
                checks: &[limbo],
                limbo: &[&own],
                ..on_main()
            },
            1,
            "not green: 8 completed cancelled x509-limbo",
        ),
        // On main, a newer run replaced that of another workflow.
        (
            "limbo replaced",
            Commit {
                checks: &[&lint_limbo],
                main: &[""],
                ..on_main()
            },
            2,
            &limbo_new,
        ),
        (
            "limbo replaced by a daily run",
            Commit {
                checks: &[&lint_limbo],
                limbo: &[&daily],
                ..on_main()
            },
            2,
            &limbo_daily,
        ),
        (
            "limbo read late",
            Commit {
                checks: &[&lint_limbo],
                limbo: &["", &newer],
                ..on_main()
            },
            2,
            &limbo_new,
        ),
        (
            "limbo never read",
            Commit {
                checks: &[&lint_limbo],
                limbo: &[""],
                ..on_main()
            },
            2,
            &over,
        ),
        (
            "limbo cancelled, none newer",
            Commit {
                checks: &[&lint_limbo],
                limbo: &[&own],
                ..on_main()
            },
            1,
            "not green: 8 completed cancelled x509-limbo",
        ),
        (
            "limbo cancelled, a fork's newer",
            Commit {
                checks: &[&lint_limbo],
                limbo: &[&fork],
                ..on_main()
            },
            1,
            "not green: 8 completed cancelled x509-limbo",
        ),
        (
            "limbo failed",
            Commit {
                checks: &[red_limbo],
                ..on_main()
            },
            1,
            "not green: 8 completed failure x509-limbo",
        ),
        (
            "fuzz replaced",
            Commit {
                checks: &[&lint_fuzz],
                limbo: &[""],
                ..on_main()
            },
            2,
            &fuzz_daily,
        ),
        (
            "fuzz cancelled, none newer",
            Commit {
                checks: &[&lint_fuzz],
                fuzz: &[&own],
                ..on_main()
            },
            1,
            "not green: 9 completed cancelled Fuzz all targets",
        ),
        (
            "limbo and fuzz",
            Commit {
                checks: &[&both],
                ..on_main()
            },
            2,
            &limbo_new,
        ),
        (
            "limbo and fuzz, one stopped",
            Commit {
                checks: &[&both],
                limbo: &[&own],
                ..on_main()
            },
            1,
            "not green: 9 completed cancelled Fuzz all targets\n8 completed cancelled x509-limbo",
        ),
        (
            "a job cancelled by itself",
            Commit {
                checks: &[lint_gone],
                ..on_main()
            },
            1,
            "not green: 7 completed cancelled Lint",
        ),
    ];
    for (name, commit, expected, says) in rows {
        let (code, printed) = answered(
            "wait",
            &["wait", COMMIT],
            &[
                ("runs", commit.runs),
                ("checks", commit.checks),
                ("main", commit.main),
                ("limbo", commit.limbo),
                ("fuzz", commit.fuzz),
            ],
        );
        assert_eq!(code, Some(*expected), "{name}: {printed}");
        assert!(printed.trim_end().ends_with(says), "{name}: {printed}");
        assert_eq!(printed.is_empty(), says.is_empty(), "{name}: {printed}");
    }
    // Each commit to read is named.
    let kinds = [
        ("runs", &[GONE][..]),
        ("checks", &[&both]),
        ("main", &[&newer]),
        ("limbo", &[&newer]),
        ("fuzz", &[&daily]),
    ];
    let (_, printed) = answered("wait", &["wait", COMMIT], &kinds);
    assert_eq!(printed, format!("{ci}\n{fuzz_daily}\n{limbo_new}\n"));
}

/// The whole of `main`: the runs, the newest first, the exit code and the line.
#[test]
fn the_state_of_main_is_that_of_its_newest_finished_push() {
    let green = "push completed success a url\n";
    let red = "push completed failure b url\n";
    let gone = "push completed cancelled c url\n";
    let going = "push in_progress - d url\n";
    let none = "no finished run on main could be read";
    let rows: &[(&[&str], i32, &str)] = &[
        (&[green, red], 0, "main: success a url"),
        (&[red, green], 1, "main: failure b url"),
        (
            &["push completed timed_out a url\n", green],
            1,
            "main: timed_out a url",
        ),
        (
            &["push completed startup_failure a url\n", green],
            1,
            "main: startup_failure a url",
        ),
        // One cancelled says nothing, and hides no red one.
        (&[gone, red], 1, "main: failure b url"),
        (&[gone, gone, red], 1, "main: failure b url"),
        (&[gone, green], 0, "main: success a url"),
        // One not finished is not waited for.
        (&[going, green], 0, "main: success a url"),
        (
            &["push queued - d url\n", going, red],
            1,
            "main: failure b url",
        ),
        // No push: a fork's branch named main, the daily run, one by hand.
        (
            &["pull_request completed failure e url\n", green],
            0,
            "main: success a url",
        ),
        (
            &["pull_request completed success e url\n", red],
            1,
            "main: failure b url",
        ),
        (
            &["schedule completed failure e url\n", green],
            0,
            "main: success a url",
        ),
        (
            &["schedule completed success e url\n", red],
            1,
            "main: failure b url",
        ),
        (
            &["workflow_dispatch completed success e url\n", red],
            1,
            "main: failure b url",
        ),
        // Nothing to say.
        (&[going, gone], 2, none),
        (&["pull_request completed success e url\n"], 2, none),
        (&["\n"], 2, none),
        (&[""], 2, none),
    ];
    for (runs, expected, says) in rows {
        let (code, printed) = answered("main", &["main"], &[("main", &[&runs.concat()])]);
        assert_eq!(code, Some(*expected), "{runs:?}: {printed}");
        assert_eq!(printed.trim_end(), *says, "{runs:?}");
    }
    assert_eq!(answered("usage", &["green"], &[]).0, Some(2));
}

/// The pull request's form is the template of the pr-maintenance skill.
#[test]
fn the_description_is_compared_with_the_report_of_its_head() {
    let skill = read(".claude/skills/pr-maintenance/SKILL.md");
    let (_, form) = skill.split_once("````markdown\n").expect("the template");
    let (form, _) = form.split_once("\n````\n").expect("its end");
    let pull = format!("{COMMIT}\n{}\n", form.replace('\n', "\r\n"));
    let job = "9 completed success Verdict report\n";
    let log = |changes: &str| {
        format!(
            "echo base: merge-base of x\nbase: merge-base of main and HEAD, a\nhead: b\n\
             == plain \n{changes}== any (x)\n0 verdict change(s); a\nverdict report: end\nPost job\n"
        )
        .lines()
        .map(|line| format!("2026-12-24T19:37:11.0000001Z {line}\r\n"))
        .collect::<String>()
    };
    let same = log("0 verdict change(s); cases not run\n");
    let moved = log("1 verdict change(s); cases not run\nchanged: crl-001-a: b -> c\n");
    let run = |name: &str, pull: &str, job: &str, log: &str| {
        let kinds: [(&str, &[&str]); 3] = [("pull", &[pull]), ("checks", &[job]), ("log", &[log])];
        answered(name, &["verdicts", "7"], &kinds)
    };
    let (code, printed) = run("same", &pull, job, &same);
    assert_eq!(code, Some(0), "{printed}");
    // The report is printed from its first line to its last.
    assert!(printed.starts_with("base: merge-base of main"), "{printed}");
    assert!(!printed.contains("verdict report: end"), "{printed}");
    assert!(!printed.contains("Post job"), "{printed}");
    let (code, printed) = run("moved", &pull, job, &moved);
    assert_eq!(code, Some(1), "{printed}");
    assert!(
        printed.contains("no item `changed: crl-001-a`"),
        "{printed}"
    );
    let named = pull.replace("moves: none", "moves: [\"changed: crl-001-a\"]");
    assert_ne!(named, pull);
    let (code, printed) = run("named", &named, job, &moved);
    assert_eq!(code, Some(0), "{printed}");
    // What is open stops a merge, as `make pr-check` may read no description.
    for (shut, open) in [
        (
            "answer: the words the owner chose, whole",
            "answer: not answered",
        ),
        ("shown: the test or command that shows it", "shown: not yet"),
    ] {
        let text = pull.replace(shut, open);
        assert_ne!(text, pull);
        let (code, printed) = run("open", &text, job, &same);
        assert_eq!(code, Some(1), "{printed}");
        assert!(printed.contains(open), "{printed}");
    }
    let rerun = "8 completed failure Verdict report\n9 completed success Verdict report\n";
    assert_eq!(run("rerun", &pull, rerun, &same).0, Some(0));
    let cut_off = same.replace("verdict report: end", "error");
    let headless = same.replace("base: merge-base of main", "x");
    let failed_again = "8 completed success Verdict report\n9 completed failure Verdict report\n";
    for (name, job) in [
        ("no-job", GREEN),
        ("running", "9 in_progress - Verdict report\n"),
        ("failed", "9 completed failure Verdict report\n"),
        ("failed-again", failed_again),
        ("other-job", "9 completed success No Verdict report\n"),
        ("part", "101\n9 completed success Verdict report\n"),
    ] {
        let (code, printed) = run(name, &pull, job, &same);
        assert_eq!(code, Some(2), "{name}: {printed}");
        assert!(printed.contains("job has passed for"), "{name}: {printed}");
    }
    for (name, log) in [
        ("no-log", ""),
        ("cut-off", &cut_off),
        ("headless", &headless),
    ] {
        let (code, printed) = run(name, &pull, job, log);
        assert_eq!(code, Some(2), "{name}: {printed}");
    }
    let (code, printed) = run("no-pull", "", job, &same);
    assert_eq!(code, Some(2), "{printed}");
    assert!(
        printed.contains("the pull request 7 could not"),
        "{printed}"
    );
    // A comparison that did not run is no pass.
    let kinds: [(&str, &[&str]); 4] = [
        ("pull", &[&pull]),
        ("checks", &[job]),
        ("log", &[&same]),
        ("form", &["true"]),
    ];
    let (code, printed) = answered("form", &["verdicts", "7"], &kinds);
    assert_eq!(code, Some(2), "{printed}");
}
