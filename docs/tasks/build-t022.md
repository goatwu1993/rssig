# BUILD-T022 build: Give every agent one development cycle, `make quick` and `make pr-check` (renamed `make check`, see "Progress")

Task detail for **BUILD-T022** in [TODO.md](../../TODO.md), which keeps the
ID, title and checkbox.

The owner approved this design, and its AGENTS.md text, in the Claude
conversation on 2026-12-09 ("design carefully. other agent must use this dev
flow indefinitely long"; "yes go ahead"). It touches BUILD-T020: step 4 runs
`package-check` with a private `CARGO_HOME`, which finishes that task too.

Part of this design is read as superseded by the owner's answer of
2026-12-23 (DOC-T040, in [doc-t040.md](doc-t040.md); the agent's reading,
which the answer does not state): CI runs the heavy checks, so no command picks pre-push
checks from the files a branch changes, `make pr-check` checks the commit
and its pull request (BUILD-T033) and runs no step of "The cycle", and the
"AGENTS.md text" below was not taken; AGENTS.md's "Commands" says what a
session runs.

## Goal

Every session, today and in a year, runs the same checks in the same order
and reports them the same way. Which checks run follows from the files a
branch changes, never from the session's judgement or the prompt that
dispatched it. The cycle fails as early as it can and never passes silently
over a check it skipped.

## What varies today (evidence)

From the task sessions' reports of 2026-12-09:

- PKITS and x509-limbo: run locally by some sessions, not others.
- `make package-check`: sometimes skipped. It failed three times on a stale
  registry extraction (BUILD-T020).
- `make lint`: run by some sessions; others ran Clippy alone.
- `make verdict-report`: run at different points, sometimes only because the
  dispatch prompt asked.
- Dispatch prompts list checks per task, so the cycle is whatever the prompt
  says.

## The cycle

1. **TDD**, as AGENTS.md says: fixture and case first, watch the intended
   failure, smallest fix.
2. **`make quick`** after each edit.
3. **`make pr-check`** before every push, including after each review round
   that changes code or tests. It is the only pre-push command.
4. **Push**, paste the summary into the PR description, run the review loop,
   and merge.

Nothing else is run as a substitute. A prompt may not add a check to the
cycle or remove one.

## `make quick` (fixed, ~1-2 min warm)

1. `cargo fmt --check` (root, `fuzz/`, `limbo/`, `pkits/`)
2. lockfile drift (`fuzz/check.sh`, `scripts/lockfile-drift.sh limbo pkits`)
3. `cargo test --locked --test repository` (TODO, skills, links, docs)
4. `cargo clippy --all-targets --locked -- -D warnings`

## `make pr-check` (`scripts/pr-check.sh`)

### Base

`git fetch origin main`, then the merge base of `HEAD` and `origin/main`. The
changed set is every path in `git diff --name-only <base>` plus uncommitted
and untracked files. If the fetch fails, every path counts as changed, and the
summary says so.

### Steps, cheapest first, stopping at the first failure

| # | Step | Runs when |
|---|---|---|
| 1 | `make quick` | always |
| 2 | `cargo test --locked` | always |
| 3 | rest of `make lint`: test-only feature sets, `lint-release`, `lint-features`, fuzz/limbo/pkits Clippy and unit tests | a trigger in the map |
| 4 | `make package-check` (private `CARGO_HOME`, BUILD-T020) | a trigger in the map |
| 5 | `make verdict-report` | a trigger in the map |
| 6 | `make limbo` | a trigger in the map |
| 7 | `make pkits` | a trigger in the map |

Fuzzing and coverage stay in CI. They are slow and do not decide a merge.

### The map (`scripts/pr-check.map`)

A data file, not code: each line is a path pattern and the steps it adds.

```text
engine/src/**            lint verdict limbo pkits package
src/**                   lint verdict package
engine/src/trust/**      limbo pkits
tests/fixtures/**        verdict
tests/cases.json         verdict
Cargo.toml engine/Cargo.toml Cargo.lock   lint package
scripts/package-features.txt              lint package
fuzz/** limbo/** pkits/**                 lint
Makefile scripts/** .github/**            ALL
docs/** *.md TODO.md CHANGELOG.md scopes.yml .claude/**   (quick and tests only)
```

**Fail safe:** a changed path that matches no line runs every step. Adding a
file in a new place never quietly runs less.

### Results and exit codes

Each step ends as one of:

- **pass**
- **fail**: stops the run, exit 1
- **not triggered**: names the rule that left it out
- **blocked**: it could not run for want of something outside the repository,
  such as the network for a corpus or a toolchain target; exit 3 at the end if
  nothing failed

`target/pr-check/summary.md` holds the base and head SHAs, the changed paths
(counted, with the first 20 listed), every step with its result, its time and
the rule that triggered it, the toolchain version, and the SHA-256 of the map
and the script, which identifies the cycle's version. The verdict report's
output is included when it ran.

The session pastes the summary into the PR description. The PR must not be
merged with exit 1. With exit 3, each blocked step is either one CI runs
(x509-limbo) or tracked as a task (AGENTS.md "Review findings", "Nothing ends as a note"); PKITS
blocked stays visible until it runs in CI (BUILD-T019).

### Overrides

- `PR_CHECK_ALL=1` runs every step, for a release or when in doubt.
- There is no variable that skips a step. Corpora can be given locally
  (`LIMBO_CORPUS`, `PKITS_CORPUS`), but the step still runs.

## Keeping it the same over time (tests in `tests/repository/`)

1. Every Makefile target the cycle uses exists, and every check target in the
   Makefile is either in the cycle or listed as CI-only, with a reason (fuzz,
   coverage).
2. Every pattern in the map matches at least one tracked file, so a stale
   pattern fails.
3. An unmatched path selects every step, tested with a planted path.
4. `pr-check.sh` with a planted failing step stops at it and exits 1. A
   blocked step exits 3. The summary lists every step.
5. AGENTS.md names `make quick` and `make pr-check` as the cycle, as
   `agents_md_names_a_skill_in_backticks_or_as_a_command` checks skill names
   today.
6. Each CI job corresponds to cycle steps, or is listed as CI-only, so CI and
   the cycle cannot drift apart unnoticed.

## Changing the cycle

- Adding a step or a trigger: decide and tell. Add it to the map with its
  test, and list it in the PR.
- Removing a step, narrowing a trigger, or adding a way to skip: ask first,
  like an AGENTS.md change, because it lowers what every future session
  checks.
- Prompts and skills never restate the steps. They say "follow AGENTS.md's
  development cycle".

## AGENTS.md text (replaces TDD step 6 and the commands block)

> **Development cycle.** Run `make quick` while working and `make pr-check`
> before every push, including after each review round that changes code or
> tests; it picks its steps from the files the branch changes
> (`scripts/pr-check.map`) and writes `target/pr-check/summary.md`, which goes
> in the PR description. Do not run other checks instead, or skip one; a
> blocked step is either run by CI or tracked as a task. Removing a step or
> narrowing a trigger is ask-first.

## Cost and limits

- Time: `quick` ~1-2 min. `pr-check` for a docs-only change ~4 min; for an
  engine change ~12-15 min with limbo and pkits (corpus cached after the
  first run).
- It relies on `origin/main` being fetchable. When it is not, it runs
  everything, so it is slower but never weaker.
- It does not replace CI. CI still runs on every PR and is what the merge
  waits for. The cycle makes local runs identical and fail fast; CI stays the
  gate.

## Progress

**Step 1, PR #233 (this task stays open for the rest).** `make help` (every
target with a `##` text, a test that none lacks one), `make quick` (formatting
of the four crates, lockfile drift, the repository tests, Clippy; it runs only
what `make lint` runs besides the repository tests) and the private
`CARGO_HOME` of `make package-check`, which finishes BUILD-T020, documented in
docs/testing.md. The owner chose this smaller first step on 2026-12-10, after
a first version of the whole design proved heavy (a rebase onto a moved `main`
recompiled everything and a full run took 15 minutes), and then dropped two
parts of it from this PR: AGENTS.md's "Commands" section and TDD step 6
naming the commands (an ask-first change, and "run all of them before every
push" is not settled: in review `make lint` and `make package-check` never
failed in ten runs, the bugs came from the review rounds, and the verdict
report and the PKITS and limbo harnesses matter only for verifier code), and
the `BLOCKED:` lines of the corpus scripts and `package-check.sh` (nothing
reads them until a runner exists). The `BLOCKED:` lines stay wanted for the
later steps and are listed in the task's entry in TODO.md; DOC-T040 wrote
AGENTS.md's "Commands" and its steps 5 and 6, by the owner's answer of
2026-12-23.

**Owner decisions made while the whole design was built (2026-12-09, relayed
by the parent session).** They are kept as recorded. Those that pick steps
from the files a branch changes are read as superseded by the owner's
answer of 2026-12-23 (DOC-T040; the agent's reading), each marked
"(superseded)", and a session of the later steps builds none of them; the others stay wanted for the runner: `make check`
instead of `make pr-check` (superseded: `make pr-check` is BUILD-T033's
check of the commit and its pull request, and no command picks steps), and
a target `make check-all` instead of
`PR_CHECK_ALL=1` (no variable changes which steps run), with
`scripts/check.sh`, `scripts/check.map` (superseded) and
`target/check/summary.md`;
`make check-plan` (a dry run: base, changed paths, each step with its rule),
printed first by `make check` (superseded); `make doctor` (the tools and versions the
steps need, each with its install command; a tool a triggered step needs
missing fails there, only a corpus that cannot be had leaves limbo or pkits
blocked); the planner in Rust, called directly by the repository tests, kept
out of both packages (a detached std-only crate), with shell only running the
chosen steps (superseded); per-step logs under `target/check/<step>.log`, with only results,
times and log paths on the terminal; two map rules beyond the design,
`tests/** engine/tests/** : lint` and `LICENSE NOTICE engine/LICENSE
engine/NOTICE : package`, since otherwise a test-only change ran every step
(superseded).

**Measured while building it** (four cores, `make check-all`, every job):

| Run | Time |
| --- | --- |
| the jobs one after another | 11 min 35 s |
| one lane per Cargo build directory, `quick` first, a failure stops every lane, warm caches | 4 min 53 s |
| the same with the dependencies optimized in test builds and the verdict report's base and head side by side, warm | 3 min 44 s |
| the same after a rebase onto a moved `main`, so most of it compiled again | 9 to 15 min |

- `[profile.dev.package."*"] opt-level = 2` about halves the specification
  runner (30 s to 15 s) and the CLI tests (7 s to 3.5 s); the engine's unit
  tests did not change (about 28 s). The first build after a lockfile change
  costs about a minute and a half more. BUILD-T051 set it for
  the `test` profile alone, since `dev` slowed CI's lint job, and measured again
  ([record](build-t051.md#measured)): the engine's unit tests gain too.
- `scripts/verdict-report.sh` ran four specification runs one after another;
  its base and head sides share nothing and run side by side (281 s to 139 s
  in the lane run).
- The specification runner's cases cannot simply run in parallel: the
  differential counters it asserts on are read per thread
  (`tests/spec.rs`, `cli_conforms_to_committed_json_specification`).
- The lanes: `quick` alone, then debug (`cargo test --locked`,
  the debug lint jobs of that version's runner), release (`lint-release`), `fuzz-lint`,
  `limbo-lint` then `limbo`, `pkits-lint` then `pkits`, `package-check` (in
  its own build directory) and `verdict-report`.
- Follow-ups step 1 does not need, each already a task: CI's
  reduced-feature tests and the macOS Clippy have no local command
  (BUILD-T024); CI's `package` job lacks the `thumbv7em-none-eabi` target, so
  no CI run builds the packaged engine for it (BUILD-T011); the review-loop
  skill names `make verdict-report` where a skill should defer to AGENTS.md
  (DOC-T021, which DOC-T040 finished).

**Edges of the private `CARGO_HOME` of `make package-check`** (BUILD-T020's
fix; settle them before it runs beside other Cargo jobs, in the runner's
lanes): (1) the private home, `<target dir>/package-check-home`, is shared by
every run with that target directory, including two worktrees sharing one, and
its preparation (removing `registry/src/*/rssig-*`, relinking) is not under a
lock, so two overlapping runs can delete the extraction the other is building
against, or build against the other's sources; a lock directory would end it;
(2) Cargo's lock on the package cache is the private home's own while
`registry/cache` and `registry/index` are the caller's, so a `package-check`
beside another Cargo job that downloads the same crate could race it; (3) a
relative path in the caller's linked `config.toml` (`build.target-dir`,
`[source] directory`) resolves against the private home's parent, and a
configuration read both through the link and by Cargo's walk up from the
checkout is read twice; (4) Cargo's automatic cleanup keeps one usage database
per `CARGO_HOME`, so the private home may in time delete crates, through the
link, that the caller's other projects use (`CARGO_GC_AUTO_FREQUENCY` is
unstable); (5) `build.target-dir` in a configuration and
`CARGO_BUILD_TARGET_DIR` do not move the private home.
