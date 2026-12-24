# BUILD-T047 build: Save what the other fuzz targets found when one fails

Record of **BUILD-T047**, finished in PR #406.

## Task scope

```yaml
outcome: >-
  A fuzz run in which a target fails on an input shrinks and saves the corpus as a passing run does, without the inputs
  that failed, unless the run is cancelled, or the shrink or an upload fails. Before, it saved nothing.
changelog: none
changes:
  - "`.github/workflows/fuzz.yml`: the fuzz step has an `id`; the steps from \"Add a corpus saved meanwhile\" to \"Save the corpus\" also run after a failed target, that one whenever the targets were fuzzed and their upload did not fail, unless the run is cancelled; the drop and the shrink each only when the step before it succeeded, and the save only when the shrink and the second upload did; \"Upload crashing inputs\" moves before them; \"Upload the inputs the shrink dropped\" (new), whenever the shrink ran, in a passing run too; the cache's key and the artifacts' names hold the attempt; \"Minimize the corpus\" gets a timeout of 60 minutes; the new step \"Drop the inputs that failed\"; the comments"
  - "`tests/repository/fuzz_workflow.rs`: the expected steps and their broken copies; `the_inputs_that_failed_leave_the_corpus_of_their_target` (new)"
  - "`docs/fuzzing.md`, \"Continuous integration\": what a failed run saves, and that a later pass does not show a fix, and what a green run's artifact and an empty `crash-` file mean; `docs/release.md`, \"Release checklist\", step 5: that a later pass does not clear a failure, that a green run's artifact can hold a finding, and to read the earlier runs on `main` before the tag"
  - "`docs/testing.md`, \"Repository checks\": the row of the fuzz workflow; `docs/harness-history.md`: a line under version 11"
  - "`TODO.md`: this entry leaves, and BUILD-T055 says which runs upload nothing; `docs/tasks/build-t055.md`: the same; `docs/tasks/build-t045.md`: a pass does not clear a failure, a green run can have a finding, the first failed run is one to check, and the key's new form; `docs/tasks/build-t047.md`: this record"
  - "BUILD-T056, opened: its entry and the BUILD row of \"Next task numbers\" in `TODO.md`, `docs/tasks/build-t056.md` (new) and its line in `milestones/0.4.0.txt`"
must_not_change:
  - "any verdict or any JSON a result carries"
  - "a run in which a target fails is still red, and its crashing inputs are still uploaded, now right after the fuzzing, so a cancel after that loses none"
  - "what a passing run saves, unless its shrink takes over 60 minutes or its upload fails, and that a run started again can save"
  - "a cancelled run saves nothing, and neither does one whose shrink stops, as at a target that does not build"
  - "`Makefile` and `fuzz/seed-corpus.sh`: the owner's option changes only the workflow, its test and documents"
  - "the times, the concurrency group, the permission, the pinned actions and the job's name"
entries_read: []
entries_changed: []
cases: []
done_when:
  - "`main_is_fuzzed_every_six_hours_and_weekly_and_no_push_or_pull_request_is` passes, and `a_broken_fuzz_workflow_is_reported` fails it on copies without the condition of a step, without the new step, with a shrink that has no timeout, and with a save that does not wait for the shrink"
  - "`the_inputs_that_failed_leave_the_corpus_of_their_target` passes, and fails without the new step"
  - "with the inputs and targets of \"What was run\" planted, `make fuzz` fails, and the new step's script and then `make fuzz-cmin`, which exits 0, leave no input that failed"
  - "the tests of what changed pass, and CI's checks of the head are green"
ask_first: >-
  answered 2026-12-24: what a failed fuzz run should do, "Shrink and save (Recommended)"; in full under "Owner decision"
depends_on: []
touches: [BUILD-T045, BUILD-T052, BUILD-T055]
review: "sonnet: one workflow, a repository test and documents; no product code, case, fixture or entry"
risk: "high: a workflow and a repository check, both checking scripts"
milestone: "0.4.0"
checked_against: 99e07a2 2026-12-24
open_points:
  - "no failed run on GitHub has been seen to save yet: the workflow runs only on main's schedule or by hand, and a session starts it by hand for no pull request (docs/fuzzing.md). BUILD-T045 checks the first runs"
```

## Owner decision

2026-12-24, in the coordinating session's selection prompt; the question was
checked before it was shown:

> When one of the 23 fuzz test programs fails, the run saves none of the new test inputs any of them found. In December, 9 failed runs on main saved nothing. A usual passing run grows the saved set by about 90 to 240. Crash files are still uploaded. What should a failed run do?

The owner chose "Shrink and save (Recommended)":

> Shrink the set as a passing run does, which drops inputs that crash or hang, then save. Pro: other programs' finds are kept; the set stays small; only the workflow, its test and docs change. Con: a failed run takes about 6 minutes longer.

This answers the CI change the task needs
([release.md](../release.md#proposed-ci-jobs)): the workflow is changed as the
chosen words say, and no other change to CI is approved by it. Where the upload
stands, the second upload, that nothing is saved when one fails, the attempt in the cache's key and the artifacts'
names, the shrink's timeout and the step that drops the inputs that failed are
the agent's own
([AGENTS.md](../../AGENTS.md#pre-10-flow), item 2).

## What was run

The chosen option says that shrinking "drops inputs that crash or hang". On
2026-12-24, with cargo-fuzz 0.13.2, a nightly toolchain, AddressSanitizer and the
Makefile's flags, a scratch clone had one input planted in each of five targets'
corpora, as a file of the text below, with a line at the start of the target that
fails on exactly that text. `make fuzz FUZZ_SECONDS=25 FUZZ_TARGETS="<the six>"`
failed on all five, and `make fuzz-cmin` then exited 0 for each target. What it
left of the inputs that failed:

| Target | Input | What the target does on it | Without the new step | With it |
| --- | --- | --- | --- | --- |
| `check_url` | `CRASH` | panics | dropped | dropped |
| `policy_tree` | `HANG` | loops without end | dropped | dropped |
| `order_names` | `OOM` | fills 3 GiB | dropped | dropped |
| `match_tsa_name` | `LEAK` | leaks 4 KiB (`Box::leak`) | **kept** | dropped |
| `parse_appx_publisher` | `SLOW` | sleeps 11 seconds, against a timeout of 10 | **kept** | dropped |

The sixth, `parse_cab_navx`, unchanged, went from 604 files to 405 both times.

- **The 11 seconds.** libFuzzer reads the timeout off a timer that fires every
  `timeout / 2 + 1` seconds (6 here) from the start of the process, so whether an
  input between 10 and 16 seconds fails depends on what ran before it. The corpus
  of that target also held an input that sleeps 1.6 seconds, and got one of 1.5
  seconds between `make fuzz` and the shrink, as from a corpus saved meanwhile.
  The input of [BUILD-T046](build-t046.md) took 10 to 15 seconds.
- **The leak.** A merge looks for leaks only when its process ends, after it has
  recorded every input.
- **Why after the restore.** "Add a corpus saved meanwhile" restores the newest
  save, usually the one the run started from, so an input dropped before it would
  come back.
- **One bug, many inputs.** The review of PR #406 made `parse_appx_publisher` panic
  on any input that holds a `=`. Of 20 inputs, 19 with one, `make fuzz` reported
  one and the shrink left 1; of 200 with one, it left none.
- **The shrink's timeout.** Of 42 passing runs of main (the last 37 push runs and
  the 5 scheduled ones, to 51471000255), the longest shrink took 25 minutes, in the
  weekly run 49369498376, after 276 of fuzzing. With 60 for the shrink that is
  under the job's 345.
- **What the shrink drops is on disk.** A corpus of `check_url` held three inputs
  that panic, one that loops and one that passes. `make fuzz-cmin` alone left the
  last and wrote the other four to `fuzz/artifacts/check_url/`, which the second
  upload takes.
- **A target that does not build** (a planted `compile_error!`) stops
  `make fuzz-cmin` with a failure, so nothing is saved, as before.
- **A merge that fails** makes `cargo fuzz cmin` print "Failed to minimize
  corpus", leave the corpus as it was and exit 0 (read in its source). The save
  then holds that target's corpus unshrunk, in a passing run too (BUILD-T056); the
  inputs that failed are gone from it already.
