# BUILD-T022 build: Give every agent one development cycle, `make quick` and `make pr-check`

Task detail for **BUILD-T022** in [TODO.md](../../TODO.md), which keeps the
ID, title and checkbox.

The owner approved this design, and its AGENTS.md text, in the Claude
conversation on 2026-12-09 ("design carefully. other agent must use this dev
flow indefinitely long"; "yes go ahead"). It touches BUILD-T020: step 4 runs
`package-check` with a private `CARGO_HOME`, which finishes that task too.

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

```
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
