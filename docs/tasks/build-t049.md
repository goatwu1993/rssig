# BUILD-T049 build: Build the fuzz targets on a pull request that changes `fuzz/`, `engine/` or `src/`

Record of **BUILD-T049**, finished in PR #402.

## Task scope

```yaml
outcome: >-
  No build-only check of the fuzz targets is added, and docs/fuzzing.md says so.
changelog: none
changes:
  - "`docs/fuzzing.md`, \"Continuous integration\": the owner's answer and what was seen"
  - "`docs/tasks/build-t049.md`: a record; `TODO.md`: this entry leaves"
must_not_change:
  - "`.github/workflows/`, and what any check runs"
entries_read: []
entries_changed: []
cases: []
done_when:
  - "`TODO.md` holds no entry for this task and `docs/fuzzing.md` gives the answer"
  - "the tests of what changed pass, and CI's checks of the head are green"
ask_first: "answered 2026-12-24: Pull requests no longer build the fuzz test programs; they are only type-checked. A break that only the real build shows would surface in a scheduled run on main, hours after merge. None seen in 580 finished runs since December 1. Add a build-only check (about 2 minutes, no fuzzing)? The words chosen: No, drop it (Recommended)"
depends_on: []
touches: [BUILD-T047]
review: "sonnet: documents only"
risk: "low: documents only"
milestone: "0.4.0"
checked_against: e8e9ed7 2026-12-24
```

## Owner decision

2026-12-24, in the coordinating session's selection prompt; the question was
checked before it was shown:

> Pull requests no longer build the fuzz test programs; they are only type-checked. A break that only the real build shows would surface in a scheduled run on main, hours after merge. None seen in 580 finished runs since December 1. Add a build-only check (about 2 minutes, no fuzzing)?

The owner chose "No, drop it (Recommended)":

> Keep today's checks. Pro: no extra runner time; keeps "fuzz only on main, not on pr". Con: a break waits for the next scheduled run (the first six-hourly one started 4 hours late), and nothing in the repository reports failed runs yet.

What was seen: no such break in 580 finished runs since 2026-12-01 (503 on pull
requests, 77 on main; cancelled runs were not read). The one build break at any
date is run 44273409751 of 2026-11-18.

## The task, as offered

- **Why.** No pull request is fuzzed (BUILD-T048). `make lint`, in CI's Lint job,
  still runs Clippy on the fuzz crate for every pull request, so a target that no
  longer type-checks fails there. A break that only `cargo fuzz` shows, on
  nightly, with the sanitizer or at the link, appears in a run on main: the
  target is not fuzzed, and the run fails and saves no corpus (BUILD-T047).
- **The work.** One job, for a pull request that changes `fuzz/`, `engine/` or
  `src/` (the `check_url` target compiles `rssig::crl::check_public_http_url`),
  that installs nightly and cargo-fuzz as `fuzz.yml` does and builds every target
  (`cargo fuzz build`) without running one. It needs no secret and only
  `contents: read`. It is a CI change, so the owner was asked
  ([release.md](../release.md#proposed-ci-jobs)).
- **What it costs.** Most pull requests change `engine/`, so most would start it.

## The build's time on a runner

Eight of the pull-request fuzz runs that passed on 2026-12-23, on
`ubuntu-latest` and with no build cache. `gh api
repos/<owner>/<name>/actions/runs/<run>/jobs --jq '.jobs[0].id'` gives the job of
a run, and `gh api repos/<owner>/<name>/actions/jobs/<job>/logs` its log, which
stamps each line. A target's build lasts from its line `== <target> (60s)` to
libFuzzer's first, `INFO: Running with entropic power schedule`.

| Part | Seconds |
| --- | --- |
| Checkout, nightly, cargo-fuzz, corpus cache and seeds, before the first target | 20 to 23 |
| The first target, with the engine and every dependency | 73 to 112 |
| The other targets together | 10 to 15 |

The run IDs: 51382662728, 51382738200, 51382819167, 51382870088, 51383225725,
51385745096, 51386421798 and 51387183076.
