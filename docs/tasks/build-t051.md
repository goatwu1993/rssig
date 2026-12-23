# BUILD-T051 build: Split CI's library feature tests in two jobs and compile dependencies optimised for tests

Record of **BUILD-T051**, finished in PR #391.

## Task scope

```yaml
outcome: >-
  CI's reduced-feature tests of the library run in two jobs side by side, where
  one job ran them one after another, and `cargo test` compiles the dependencies
  optimised, where it compiled them unoptimised.
changelog: none
changes:
  - "`.github/workflows/ci.yml`: the steps of `verify` and `retrieval` leave `library-features` for the new job `verification-features`"
  - "`Cargo.toml`: `[profile.test.package.\"*\"]` with `opt-level = 2`"
  - "`Makefile`, `lint-decoders`: `--config` keeps its dependencies unoptimised, as before; `tests/repository/cycle.rs`, `lint_checks_the_compiled_decoders_of_names`: the command"
  - "`tests/repository/ci.rs`: `LIBRARY_COMMANDS` and `the_library_jobs_run_every_command_once_between_them`, and `only_cargo_test_compiles_the_dependencies_optimised`"
  - "the texts that name the job or say what it runs: `docs/testing.md` (with a row for each check and a paragraph on the profile), `docs/release.md`, `Makefile`, `scripts/package-features.txt`, `tests/repository/release.rs`, `docs/tasks/build-t022.md`, `docs/tasks/limit-t043.md`"
  - "`docs/tasks/build-t051.md` (new): this scope, the owner's words, the estimates and the durations"
  - "`TODO.md`: the `BUILD` row of \"Next task numbers\"; BUILD-T052 enters, with `docs/tasks/build-t052.md` (new); BUILD-T014, BUILD-T022 and BUILD-T024 name both jobs or what is left"
  - "`milestones/0.4.0.txt`: `if-ready` lines for this task and BUILD-T052"
must_not_change:
  - "any verdict or any JSON a result carries"
  - "the commands CI runs: each of the one job's runs once, with the same toolchain; the Clippy runs for `thumbv7em-none-eabi` stay in the job that installs that target"
  - "what starts the workflow, its permissions and its actions"
  - "debug assertions and overflow checks in test builds, which stay on in both packages and in the dependencies"
  - "both packages' own code, which stays unoptimised in tests: the coverage counts depend on it"
  - "the coverage report's counts"
  - "what each test asserts, the `lint-decoders` command pin aside, and that each still runs"
  - "the release profile, and the sets, targets and files `make package-check` builds and `cargo package` ships"
  - "the job name \"Library features and no_std\""
entries_read: []
entries_changed: []
cases: []
done_when:
  - "`the_library_jobs_run_every_command_once_between_them` passes, and each of its rules fails a broken copy"
  - "`only_cargo_test_compiles_the_dependencies_optimised` passes, and each of its rules fails a broken copy"
  - "`cargo test --unit-graph` shows `opt_level` 2 on every package outside the workspace and 0 on the two"
  - "CI's checks of the head are green; the workspace's `cargo test` runs in them (`verify`, `library-features`, `verification-features`, `coverage` and the head's side of the verdict report) compile the dependencies optimised. `make lint-decoders` takes the setting back, the detached crates `fuzz/`, `limbo/` and `pkits/` have their own profiles, and the verdict report's base side has the base's."
  - "the durations of `ci.yml`'s jobs in runs of this change stand in the table beside runs without it, a job that took longer named as such"
ask_first: >-
  answered 2026-12-23: what else should change to make CI faster, quoted in full
  under "Owner decision" below: "Split the slow job in two (Recommended)" and
  "Faster test builds (Recommended)", both chosen.
depends_on: []
touches: [BUILD-T014, BUILD-T022, BUILD-T024, LIMIT-T043]
review: "sonnet: one workflow, a build profile, one Makefile command, two repository tests and documents; no product code, case, fixture or entry"
risk: "high: a workflow, the Makefile, repository checks and `Cargo.toml`"
milestone: "0.4.0"
checked_against: b972cd7 2026-12-23
open_points:
  - "the numbers: PR #388 is merged, and this task and its follow-up were renumbered from main's row after it. PR #383, open, takes one number from the same row and is expected to merge after this one, so it is the one to renumber"
```

## Owner decision

On 2026-12-23, in the Claude conversation, a selection prompt headed "CI speed"
in which several options could be chosen. A second agent checked its text before
it was shown. It is the approval a CI change needs
([release.md](../release.md#proposed-ci-jobs)). The question:

> You chose fuzz only on main. That frees about a third of today's runner time:
> by my estimate a push at 13:00-17:00 UTC passes the Rust checks in 15-17 min,
> not 27. At quiet hours it stays about 13 min, as one job (library feature
> tests) runs its steps one after another. Lint, tests, coverage and packaging
> already run side by side. A build cache would save under a minute, so it is
> not offered. What else should change?

Both of these were chosen; "Nothing more" was not:

> **Split the slow job in two (Recommended)**: The library feature tests run as
> two jobs side by side: same commands and rights, nothing checked less.
> Estimate: quiet hours 13 to 8 min, busy 10-13. Pro: the surest big gain.
> Splitting further adds little, as coverage (7 min) is next. Con: one more
> runner per push, and some code is built twice. Changes the CI workflow and its
> docs.

> **Faster test builds (Recommended)**: Outside libraries, such as crypto, are
> compiled optimised for tests. No check changes. Pro: two slow test sets ran
> 2-3x faster here; local tests gain too; no extra runner. Estimate: quiet hours
> 13 to 8-10 min alone, about 6 with the split. Con: a fresh build takes about
> 1.5 min longer; not yet tried on CI, and the full suite was not run this way.
> Changes Cargo.toml, not CI.

Where the split falls and what the new job is called is the agent's
(AGENTS.md, "Pre-1.0 flow", item 2).

## Where the split falls

`verification-features` runs the engine's tests with `verify` and with
`retrieval`, the two longest steps of the one job in run 51387183350, and
`library-features` every other command.
It is the most even of three splits, by the step times of that run, whose one
job ran them all:

| Second job | Its steps | The first job's steps |
| --- | --- | --- |
| `verify`, `retrieval` (chosen) | 327 s | 368 s |
| `retrieval` and the application's three sets | 391 s | 304 s |
| the application's three sets | 224 s | 471 s |

It is not the one that repeats the least work: more dependency builds are made
in both jobs than in either other split.

## What the profile setting reaches

`"*"` is every package outside the workspace, build scripts and procedural
macros included. `RUSTC_BOOTSTRAP=1 cargo test --locked --unit-graph -Z
unstable-options` before and after shows `opt_level` 2 on each of them and 0 on
the two packages, and `debug_assertions` and `overflow_checks` as before: no
arithmetic check is lost.

| Build | Result | Time |
| --- | --- | --- |
| `cargo test` | the same tests, the dependencies' code optimised | a longer first build, shorter runs |
| `make coverage`, which runs `cargo test` | the same figures: rssig's own code stays unoptimised, and `cargo llvm-cov --locked --workspace --test spec --json --summary-only` gave each file the same counts with both settings | the same two effects |
| Clippy, `thumbv7em-none-eabi` included, and rustdoc (`dev`) | unchanged | unchanged |
| `make lint-decoders` | unchanged: its command takes the setting back | unchanged in CI, whose Lint job starts from an empty build directory; in one `cargo test` also uses, the dependencies are built a second time, once after a clean or a lockfile change (132 `Compiling` lines and 78 s on the busy machine below), and both copies stay on disk |
| `make package-check` (`dev`) | the same sets, targets, files and builds; the packaged `rssig` manifest carries the table, which only its own tests would read | unchanged |
| `cargo build --release`, and what `cargo install` builds | `cargo build --release --unit-graph` prints the same bytes | unchanged |
| `fuzz/`, `limbo/`, `pkits/` | unchanged: each has a manifest and profiles of its own | unchanged |

**Why `test` and not `dev`**, the profile [BUILD-T022](build-t022.md#progress)
tried. On `dev` it reaches Clippy and `cargo doc`, which compile build scripts
and procedural macros optimised then, and `cargo package`'s build of `rssig` and
the builds of `make lint-decoders`, which compile every dependency so, and none
of these gains from it. Run 51411569343, the change as it then was, with the
table on `dev` and no `--config` in `lint-decoders`, against 51410718054, before
the change:

| Job | Before | With `dev` |
| --- | --- | --- |
| Lint | 485 s | 966 s |
| of it, `make lint-decoders`: the build of its test binary, then its tests | 24 s, 87 s | 96 s, 191 s |
| Packaged crates | 92 s | 172 s |
| of it, the first builds of the packaged engine, then of `rssig` | 21 s, 39 s | 21 s, 122 s |

The setting is not all of it: the Lint job's runner was slower in the second run
too. The builds of `fuzz/`, `limbo/` and `pkits/` took 103 s and not 67 s, and
the `release` Clippy runs 71 s and not 53 s, and `profile.dev` reaches neither.
The other builds of Packaged crates took the same time in both runs.

`make lint-decoders` builds twice over: `cargo test` builds the binary of the
repository tests, in the `test` profile, and the tests in it build the engine
with `cargo rustc`, in `dev`. So on `test` the setting still reaches the first,
which its `--config` takes back. The 96 s of the first are therefore no cost of
`dev` against `test`: on `test` without the `--config` that build took 83 and
98 s ([the group "first"](#on-ci)).

## Measured

On a four-core machine that other work kept busy, 2026-12-23, one after another
from an empty build directory, so only the ratios mean something; every test
passed. The setting was then on `dev`, which gives `cargo test` the same builds.

| Command | Before | After |
| --- | --- | --- |
| `cargo test --locked --no-run` | 170 s | 327 s |
| `cargo test --locked --test spec` | 209 s | 75 s |
| `cargo test --locked -p rssig-engine -p rssig --lib` | 208 s | 119 s |

[BUILD-T022](build-t022.md#progress) found no change in the engine's unit tests;
here they gain too.

### On CI

How long each job of `ci.yml` ran, without its wait for a runner (`gh api
repos/<owner>/<name>/actions/runs/<run>/jobs`). The table holds the runs listed
here: some of pull requests without this change, and the finished runs of this
branch's heads from 51416078816 to 51448919805. Later runs, that of the head
that holds this text included, are not in it. Before PR #388 a pull request also
had a fuzz run, in a workflow of its own that the table leaves out: there was
one beside each run of the first three groups but 51412009172, which is of
PR #388's own branch.

- before, of three pull requests without this change: 51410718054, 51412009172
  and 51412268658;
- first, of this pull request while `make lint-decoders` still built its test
  binary with optimised dependencies: 51416078816 and 51420685037;
- after, with the change as it is: 51424988095, 51428364020, 51433334282 and
  51438422979;
- since #388, the same change on a main without that fuzz run: 51442508317 and
  51448919805.

The last row is the time from the run's `created_at` to the end of its last job,
the waits for a runner included.

| Job | Before | First | After | Since #388 |
| --- | --- | --- | --- | --- |
| Library features and no_std | 641, 917, 644 s | 290, 427 s | 349, 451, 422, 464 s | 339, 447 s |
| Verification and retrieval features | none | 229, 297 s | 290, 247, 285, 269 s | 218, 185 s |
| Verify (ubuntu-latest) | 458, 382, 302 s | 211, 283 s | 288, 206, 294, 297 s | 205, 215 s |
| Coverage (Cobertura and HTML) | 352, 402, 491 s | 257, 250 s | 321, 318, 257, 258 s | 268, 317 s |
| Lint | 485, 512, 573 s | 569, 665 s | 510, 382, 489, 505 s | 518, 552 s |
| of it, the build of the test binary of `make lint-decoders` | 24, 24, 28 s | 83, 98 s | 24, 19, 24, 24 s | 25, 26 s |
| Packaged crates | 92, 78, 73 s | 77, 100 s | 98, 72, 83, 68 s | 94, 77 s |
| all jobs together | 2,028, 2,291, 2,083 s | 1,633, 2,022 s | 1,856, 1,676, 1,830, 1,861 s | 1,642, 1,793 s |
| the longest job | 641, 917, 644 s | 569, 665 s | 510, 451, 489, 505 s | 518, 552 s |
| from the push to the end of the last job | 669, 1,327, 1,295 s | 576, 673 s | 746, 611, 919, 800 s | 861, 559 s |

Two jobs took longer in some tabled run of this change than in every tabled run
before it: Packaged crates (100, 98 and 94 s against at most 92 s), whose builds
are the same (`cargo package --workspace --locked -v` runs no rustc with
`opt-level=2`), and Lint, in the group "first" (665 s against at most 573 s).
Lint is the longest job in all but one of the tabled runs of the change as it
is, and Library features and no_std in that one ([BUILD-T052](build-t052.md)).

### Against the estimates

What the owner was told, and what was measured. The owner's minutes are for a
push to pass, so they stand beside the last row of the table above. In the
tabled runs the longest job alone took 641 to 917 s before the change and 451 to
552 s with it as it is.

| Told | Measured |
| --- | --- |
| "quiet hours 13 to 8-10 min alone" | not measured: no run had the faster builds without the split |
| "about 6 with the split", at quiet hours | 9.3 min: 559 s from the push to the end of the last job in run 51448919805, whose jobs waited 22 s at most for a runner; its longest job, Lint, ran 552 s. In the other tabled runs of the change as it is, with waits of up to 431 s, 611 to 919 s (10.2 to 15.3 min); in the tabled runs before the change, 669 to 1,327 s (11.2 to 22.1 min) |
| "quiet hours 13 to 8 min, busy 10-13" for the split alone | not measured: no run had the split alone |
| "two slow test sets ran 2-3x faster" | 209 to 75 s and 208 to 119 s, so 2.8 and 1.7 times, on a busy machine |
| "a fresh build takes about 1.5 min longer" | the first test build: 170 to 327 s, so about 2.6 min longer, on a busy machine |
