# BUILD-T048 build: Stop fuzzing pull requests; main's scheduled runs are the fuzzing

Record of **BUILD-T048**, finished in PR #388.

## Task scope

```yaml
outcome: >-
  No pull request starts a fuzz run; main is fuzzed every six hours and longer
  once a week, as before, and by hand.
changelog: none
changes:
  - "`.github/workflows/fuzz.yml`: no `pull_request` event; `cancel-in-progress: false`; the three steps that save the corpus lose their condition; the comments"
  - "`tests/repository/fuzz_workflow.rs`: `on` holds the schedule and the manual run alone, no run cancels another, the steps have no condition on the event; broken copies that put a push, a pull request or `pull_request_target` back; the rule \"not every pull request is fuzzed\" goes with its broken copy, a `paths` filter, as does the copy without the event; the main test is renamed to `main_is_fuzzed_every_six_hours_and_weekly_and_no_push_or_pull_request_is`; the comments; `lint_runs_clippy_on_the_fuzz_crate` (new) with its broken copies: the Lint job's `make lint` step and the keys of its environment, that `make fuzz-lint` calls Clippy on `fuzz/Cargo.toml` and fails when it fails, and that the dry run of `make lint` lists the same command"
  - "`docs/fuzzing.md`: what the stable checks do with the targets; \"Continuous integration\": the trigger table, when a crash is found, when a session starts the workflow by hand, how to fuzz a change before its merge (its target, locally), which run waits, what Lint checks and what no check of a pull request does"
  - "`docs/testing.md`, \"Repository checks\": the row of the fuzz workflow; `docs/security-review.md`: the row of the fuzz targets; `docs/tasks/build-t043.md`: a dated line under its header"
  - "`docs/release.md`, \"Release checklist\": the new step 5, a fuzz run by hand on the release commit, and the numbers of the steps after it"
  - "`docs/tasks/build-t048.md` (new): this scope, the owner's words and the runs of one day"
  - "`TODO.md`: the BUILD row of \"Next task numbers\"; BUILD-T045 says why 0.4.0 requires it, and BUILD-T049 and BUILD-T050 enter; `docs/tasks/build-t045.md`, `docs/tasks/build-t049.md` (new), `docs/tasks/build-t050.md` (new); `milestones/0.4.0.txt`: BUILD-T045 moves to `required`, this task and BUILD-T050 enter as `required` and BUILD-T049 as `if-ready`"
must_not_change:
  - "any verdict or any JSON a result carries"
  - "the six-hourly and weekly `cron` lines and durations, the concurrency group, and the manual run with its `seconds`"
  - "the job's name, \"Fuzz all targets\", which `wait_for_ci` in `.claude/skills/pr-maintenance/commands.md` leaves out until it completes"
  - "the Lint job of `.github/workflows/ci.yml` runs `make lint`, so `fuzz-lint` still type-checks every target on each pull request; `lint_runs_clippy_on_the_fuzz_crate` holds that step, the keys of its environment and the Clippy command of `lint` and `fuzz-lint`, and nothing else of it"
  - "the workflow's permission, `contents: read`, its pinned actions and its lack of secrets"
  - "AGENTS.md and the skills: the owner's answer of 2026-12-23, \"keep the word\", keeps what they say of a fuzz run that may still be running"
entries_read: []
entries_changed: []
cases: []
done_when:
  - "`main_is_fuzzed_every_six_hours_and_weekly_and_no_push_or_pull_request_is` passes, and `a_broken_fuzz_workflow_is_reported` shows it fail on a copy that puts each of the three events back"
  - "`lint_runs_clippy_on_the_fuzz_crate` passes, and each of its rules fails on a broken copy"
  - "`TODO.md` holds BUILD-T050 and `milestones/0.4.0.txt` requires it"
  - "`docs/fuzzing.md`, \"Continuous integration\", says that a session starts the workflow by hand for no pull request and no push, and never without need"
  - "the head of this pull request has no check named \"Fuzz all targets\""
  - "no text of the tree but records, AGENTS.md and the skills says that a pull request is fuzzed: each hit of `git grep -n -i fuzz -- ':!docs/tasks' ':!docs/rfc' | grep -i -E 'pull.request|every PR|on a push'` is read by hand"
  - "the tests of what changed pass, and CI's checks of the head are green"
ask_first: >-
  answered 2026-12-23: the owner's own instruction, "fuzz only on main, not on
  pr", and an answer on what AGENTS.md and the skills say of a fuzz run, "keep
  the word. make sure task add fuzz target. and also make sure a agent do not run
  it unnecessary"; both in full under "Owner decisions" below
depends_on: []
touches: [BUILD-T043, BUILD-T045, BUILD-T046, BUILD-T047]
review: "sonnet: one workflow, a repository test and documents; no product code, case, fixture or entry"
risk: "high: a workflow and a repository check, both checking scripts"
milestone: "0.4.0"
checked_against: b1c1653 2026-12-23
open_points:
  - "PR #383, open at `f8ee998`, whose own task `touches` cannot name while main has not issued its number, takes the number BUILD-T048 too, for \"Keep two sessions' builds out of one target directory\": both add `docs/tasks/build-t048.md`, the BUILD row of `TODO.md` conflicts, and a union merge of `milestones/0.4.0.txt` would list the ID twice. This pull request merges first, and #383 takes a new number at its rebase"
  - "PR #391, a draft at `5e89796`, takes BUILD-T048 and BUILD-T049 too, for the CI library jobs and a build cache, with a document for each: it renumbers in the same way. It also edits `tests/repository/ci.rs`, which this pull request leaves alone"
```

## Owner decisions

Both on 2026-12-23, in the Claude conversation.

**The instruction.** Between 17:38 and 17:40 UTC, "i
think fuzz is only run on main? why it still occupy runner", and about 17:41 UTC,
"fuzz only on main, not on pr". No question with options was put, so there was
none to check. The instruction is the approval a CI change needs
([release.md](../release.md#proposed-ci-jobs)).

**What AGENTS.md and the skills say of an unfinished fuzz run**, about 18:17 UTC.
The question was checked before it was shown: "#388 (BUILD-T048, not merged)
stops fuzzing pull requests. AGENTS.md and two skills still let a merge or a
review round go ahead while a fuzz run is unfinished. After #388, a pull request
can only have such a run if someone starts it by hand on the branch, or if it is
left from a push before the merge. Remove those words (task BUILD-T050)? What
rssig accepts does not change." The options were "Remove them in #388
(Recommended)", "Remove them later, on their own" and "Keep the words". The owner
chose none of the labels and wrote: "keep the word. make sure task add fuzz
target. and also make sure a agent do not run it unnecessary". Carried out as:

- the words in AGENTS.md and the skills stay, and the task that would have
  removed them, which had the number BUILD-T050 in this pull request, is dropped;
- a task that adds a parser or a public parse or verify entry point adds its fuzz
  target, as AGENTS.md asks today: BUILD-T050 is now the task to check it;
- a session starts the workflow by hand for no pull request and no push, and
  never without need ([fuzzing.md](../fuzzing.md#continuous-integration)). That
  the release checklist's run is the one need so far, and that a task names any
  other in its scope, is this task's reading and not the owner's words.

## The runs of one day

The runs of `fuzz.yml` created on 2026-12-23, counted at 17:42 UTC
(`gh api "repos/<owner>/<name>/actions/workflows/fuzz.yml/runs?created=>=2026-12-23&per_page=100"`,
every page):

| Started by | Runs | Cancelled | Passed | Unfinished |
| --- | --- | --- | --- | --- |
| a pull request | 328 | 217 | 103 | 8 |
| a push to main, before BUILD-T043 merged | 31 | 24 | 7 | 0 |
| hand | 4 | 2 | 2 | 0 |

The 103 that passed on a pull request took 25 to 48 minutes, the median 33, from
`run_started_at` to `updated_at`.
