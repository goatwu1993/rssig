# BUILD-T040 build: Run the macOS tests daily instead of on every push, and correct the texts

Record of **BUILD-T040**, finished in PR #377.

## Task scope

```yaml
outcome: >-
  CI tests on macOS once a day and when its workflow is started by hand, where it tried on every
  push to main, weekly and by hand; the texts say so, and a release needs such a run by hand.
changelog: none
changes:
  - "`.github/workflows/ci.yml`: the daily schedule, the `verify` matrix, the event in the concurrency group, the comments over each, and the comment over the `lint` job's step `Check the macOS build from Linux`"
  - "`tests/repository/ci.rs` (new): `macos_is_tested_daily_and_by_hand_and_on_no_push`, which pins what starts `ci.yml` (every push to main, every pull request, the daily schedule, by hand, nothing else), that no job has an `if`, a `needs`, a `continue-on-error`, a `concurrency` or `permissions` of its own, the runner of each job, the workflow's concurrency group and when a newer run cancels an older, each whole, and the read permission, not steps or timeouts; `tests/repository.rs`: the module"
  - "`docs/testing.md`, \"CI\": when macOS runs, what a cancelled job means, which runs on main a newer push replaces; \"Repository checks\": the new test's row"
  - "`docs/release.md`: \"Supported toolchain\" and the `aarch64-apple-darwin` row of \"Targets\" (when macOS runs), and the release checklist's new step 4"
  - "`README.md`: the sentence on GitHub Actions"
  - "`TODO.md` and `milestones/0.4.0.txt`: BUILD-T044, what only main can show"
must_not_change:
  - "the jobs a push or a pull request runs, but for the macOS one of a push"
  - "the workflow's read-only permission, its actions and their pins, and that it uses no secret"
  - "that a newer push to a pull request cancels its older run"
  - "`.claude/skills/pr-maintenance/SKILL.md`, \"Merge\", which excuses a `Verify (macos-latest)` cancelled for want of a runner when main's checks are read after a merge: it stays true, since a daily run or one started by hand on that commit can still show such a job"
entries_read: []
entries_changed: []
cases: []
done_when:
  - "`macos_is_tested_daily_and_by_hand_and_on_no_push` passes, and fails on a copy of the workflow with any one of the facts `changes` lists for it broken"
  - "no text outside the records says that macOS runs on a push, weekly or for every commit"
  - "a run started by hand on the branch has a `Verify (macos-latest)` job and a `Verify (ubuntu-latest)` one, and the pull request's own run has no macOS job"
ask_first: >-
  answered 2026-12-23: "BUILD-T040: the CI file says every commit on main is tested on macOS, but
  GitHub often finds no free Mac [...] What should CI do?" (shortened): "Daily macOS run (Recommended)"
depends_on: []
touches: [BUILD-T008, BUILD-T029, BUILD-T043]
review: "sonnet: one workflow, one repository test and documents; no product code, case, fixture or entry"
risk: "high: a workflow and a repository check, both checking scripts"
milestone: 0.4.0
checked_against: 015d32c 2026-12-23
```

## Owner decision

2026-12-23, in the Claude conversation (PR #375): "Daily macOS run
(Recommended)": "Nothing rssig accepts or rejects changes. No macOS job per
push; run daily (today weekly) and by hand before releases; correct the
texts. Pro: far less false red. Con: far fewer macOS runs; a break shows a
day or more later." The answer is the approval a CI change needs
([release.md](../release.md#proposed-ci-jobs)).

## The runs that show it

On `e4cbc7b`, with the `ci.yml` of this change, run
[51337515256](https://github.com/goatwu1993/rssig/actions/runs/51337515256),
started by hand, has the jobs `Verify (macos-latest)` and
`Verify (ubuntu-latest)`; run
[51335655802](https://github.com/goatwu1993/rssig/actions/runs/51335655802),
the pull request's, has no macOS job. A push's run and a scheduled one are
BUILD-T044.

## Why the event is in the concurrency group

GitHub keeps one waiting run in a concurrency group: "any existing `pending`
job or workflow in the same concurrency group will be canceled and the new
queued job or workflow will take its place" (GitHub's documentation source,
[actions-group-concurrency.md](https://github.com/github/docs/blob/main/data/reusables/actions/actions-group-concurrency.md),
read 2026-12-23). A daily run that waited behind a push's run on main would
be lost to the next push, and with it the day's only macOS run.
