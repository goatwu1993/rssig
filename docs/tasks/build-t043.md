# BUILD-T043 build: Fuzz main every six hours instead of on every push

Record of **BUILD-T043**, finished in PR #378.

2026-12-23: [BUILD-T048](build-t048.md) stopped fuzzing pull requests. What this
record says of a pull request's run held until then; the rest stands.

## Task scope

```yaml
outcome: >-
  A push to main starts no fuzz run; a scheduled run every six hours fuzzes
  every target for 60 seconds on main, the weekly long run stays, in a
  concurrency group of its own, and no run on main is cancelled while it runs.
  Before, each push started a run and cancelled the one before it, which saved
  none of the inputs it had found.
changelog: none
changes:
  - "`.github/workflows/fuzz.yml`: no `push` event; a `cron` line of every six hours beside the weekly one; `FUZZ_SECONDS` names the weekly line; the schedule is part of the concurrency group, where only a pull request's newer run cancels the older; the step \"Add a corpus saved meanwhile\"; the comments"
  - "`docs/fuzzing.md`, \"Continuous integration\": the trigger table, what a push no longer starts, which run cancels, waits for or replaces which, how the corpus is saved, and where a failed scheduled run is seen"
  - "`docs/security-review.md`, the row of the fuzz targets: when they run"
  - "`tests/repository/fuzz_workflow.rs` (new): every mapping of the workflow, whole or held to its keys, its times and its timeout against `docs/fuzzing.md`, and every step but the commits its actions are pinned to and the script of the duration check; `tests/repository.rs`: the module; `docs/testing.md`, \"Repository checks\": its row"
  - "`TODO.md`: this entry leaves, and BUILD-T045, BUILD-T046 and BUILD-T047 enter, each with its line in `milestones/0.4.0.txt`; `docs/tasks/build-t045.md` (new) and `docs/tasks/build-t046.md` (new): their detail"
must_not_change:
  - "any verdict or any JSON a result carries"
  - "a pull request's fuzz run: its targets, 60 seconds each, the corpus read and never saved, and a newer push cancelling the older run"
  - "the weekly run: its `cron` line, 03:17 UTC on Mondays, and its duration, 900 seconds a target or 16,200 divided by the number of targets if less"
  - "the job's name, \"Fuzz all targets\", which `wait_for_ci` in `.claude/skills/pr-maintenance/commands.md` leaves out"
  - "the workflow's permission, `contents: read`, its actions and its lack of secrets"
  - "AGENTS.md and the skills: \"the fuzz job may still be running\" stays true of a pull request"
entries_read: []
entries_changed: []
cases: []
done_when:
  - "`main_is_fuzzed_every_six_hours_and_weekly_and_not_on_a_push` passes and `a_broken_fuzz_workflow_is_reported` shows each of its rules fail on a broken copy, the two on the file's parsing included"
  - "a run started by hand on the branch passes, and a second one started meanwhile waits and does not cancel it"
  - "no text of the tree but records says that a push to main is fuzzed"
  - "`cargo test --locked` passes"
ask_first: >-
  answered 2026-12-23: two questions, quoted in full with their answers under
  "Owner decisions" below: how a push to main is fuzzed, answered "One nightly
  run", then how often main is fuzzed, answered "Every 6 hours (Recommended)",
  which replaces the first and is in force.
depends_on: []
touches: [BUILD-T040, BUILD-T045, BUILD-T047]
review: "sonnet: one workflow, a repository test and documents; no product code, case, fixture or entry"
risk: "high: a workflow and a repository check, both checking scripts"
milestone: "0.4.0"
checked_against: 3af6c6b 2026-12-23
```

## Owner decisions

Both on 2026-12-23, in the Claude conversation. Together they are the approval a
CI change needs ([release.md](../release.md#proposed-ci-jobs)).

**In force: "Every 6 hours (Recommended)".** The question: "BUILD-T043 (PR #378,
in review) carries out your choice of one nightly fuzz run on main. You asked
whether it should be every hour. A fuzz run on main takes 35 to 62 minutes (the
last 8 that finished), so hourly runs would follow one another with little or no
gap. Pull requests are fuzzed too, but merge before that run finishes (the last
30 all did; all then passed). The weekly long run stays in every option. How
often should main be fuzzed?" The chosen option's text: "Nothing rssig accepts
or rejects changes. Up to four runs a day; #378 changes so a new run never
cancels a running one. Pro: more chances each day to find a crash and save new
inputs. Con: about 3 runner-hours a day instead of 1 (free: public repository);
GitHub has started scheduled runs here 7 to 17 hours late and may drop some."
The other options were "Every hour" and "Nightly, as chosen".

**Replaced the same day: "One nightly run"**, which was not the recommended
option, "Let main runs finish (Recommended)". The question: "Fuzzing (no task
yet): each push to main starts a fuzz run of about 50-60 minutes and cancels the
one before, the weekly long run included. 23 of the last 30 finished push runs
on main were cancelled, and a cancelled run saves none of the inputs it found.
Change it?" The chosen option's text: "Nothing rssig accepts or rejects changes.
No fuzz run per push; one each night; PRs as today. Pro: pushes no longer cut
runs off. Con: a crash on main shows a day or more late (GitHub has started
scheduled runs hours late), not tied to one commit." That no push is fuzzed
still holds.

The rest is part of carrying the answer out and moves nothing rssig accepts, so
it is the agent's (AGENTS.md, "Pre-1.0 flow", item 2): the hours, the weekly
run's own concurrency group, what a run started by hand does, and the step that
adds a corpus saved meanwhile. BUILD-T047 is the owner's, as it changes what a
failed run does, which neither question covers.

## When GitHub started the weekly run

Its `cron` line says Mondays 03:17 UTC. The runs of the event `schedule` that
the command in [fuzzing.md](../fuzzing.md#continuous-integration) lists:

| Started (UTC) | Ended (UTC) |
| --- | --- |
| 2026-11-23 12:36 | 15:57 |
| 2026-11-30 13:38 | 17:15 |
| 2026-12-07 13:21 | 17:48 |
| 2026-12-14 19:11 | 00:14 the next day |
| 2026-12-21 10:31 | 15:03 |

So hours between the two `cron` lines do not keep the runs apart. Two runs that
overlap each save a corpus, and the next run restores the newest save alone.
That is why a run that saves the corpus first adds the newest one saved
meanwhile. Late runs may also arrive close together, and GitHub replaces a
waiting run by a newer one of its group: in one group with the six-hourly runs,
the weekly run could be the one replaced.

## What a manual run showed

On 2026-12-23, started by hand on the pull request's branch with 10 `seconds`,
three runs of the workflow as it merges:

- Run 51348291854 passed. Its job's log shows each of the 22 targets fuzzed for
  10 seconds. The corpus was then minimized and saved once, in the branch's own
  scope, which a run on main cannot read.
- In that run "Add a corpus saved meanwhile" succeeded and added nothing. The
  branch had a save of its own, of the manual run 51337502087, which GitHub finds
  before main's: the step restored that again, and not the one main's run
  51342874363 had saved meanwhile. It removed nothing the run had found, as
  `order_names` started from 1,487 files and was minimized from 1,619. That the
  step adds a corpus is still to be shown.
- Run 51348809614, started while the first ran, waited and did not cancel it.
- Run 51349017045, started after that, took the waiting run's place, which
  GitHub cancelled. It was let go in the second the first one ended, and was
  then cancelled by hand.

What only a scheduled run can show is left to
[BUILD-T045](build-t045.md).
