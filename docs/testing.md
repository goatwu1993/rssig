# Tests and coverage

## Formatting and lint rules

Rust uses [Clippy](https://doc.rust-lang.org/clippy/) for linting and
[rustfmt](https://github.com/rust-lang/rustfmt) for formatting. Together they
serve the role of a lint/style toolchain such as golangci-lint and gofmt.
Install the development components for a rustup-managed toolchain:

```sh
rustup component add rustfmt clippy
```

Run the same formatting and lint checks used by CI:

```sh
make lint
```

The phony `lint` target runs `cargo fmt --check` followed by
`cargo clippy --all-targets --locked -- -D warnings`. It checks every Rust
target, including tests, without rewriting files. It then runs Clippy on the
engine's library with the test-only features the application's tests enable
(`revocation-crosscheck`, `path-differential`, `crl-differential`; the
workspace run unifies them with `chain-harness`), then with
`path-differential` alone and with each other test-only feature that enables webpki
(`crl-differential`, `revocation-crosscheck`) alone, since each compiles a
different part of it (CRL-T093). Then it runs `make lint-release`, which runs
`cargo clippy --release -- -D warnings`, the profile without debug assertions,
on the engine's library with each test-only feature alone (`revocation-crosscheck`,
`path-differential`, `crl-differential`, `chain-harness`, `fuzzing`) and with the
combinations the application's dev-dependency, `fuzz/`, `limbo/` and `pkits/`
enable, then on the whole workspace with its tests. The revocation cross-check
compiles only with debug assertions, so what only it uses is dead code in a
release build, which the debug runs above cannot see (BUILD-T018; `limbo/` and
`pkits/` build their own release profile with debug assertions, CRL-T100, so the
sets are the engine's, not those crates'). Then it runs `make lint-decoders`,
the [decoders and encoders of names](#decoders-and-encoders-of-names) in the compiled engine. Last, it runs `make lint-features`, which runs
`cargo clippy --all-targets -- -D warnings` on each package alone under every
reduced feature set CI's `library-features` and `verification-features` jobs
test: the engine with `--no-default-features` and each host set of
`scripts/package-features.txt`
and `verify`, the application with `--no-default-features` and each of
`crl-fetch`, `system-roots` and `cli`. Those builds compile code the default
build does not (test helpers whose tests need `std`, say), and the jobs'
`cargo test` runs do not fail on a warning (BUILD-T016). Then `make lint-doc` runs `cargo doc --no-deps --locked --workspace --all-features` with `RUSTDOCFLAGS="-D warnings"`, and again with `--document-private-items`: a link that resolves to nothing, or a public item linking a private one, fails it (BUILD-T023). It also documents each reduced feature set of `lint-features` with the private items, since a link whose target only some features compile resolves with all of them and not with fewer, and it unexports `CARGO_ENCODED_RUSTDOCFLAGS`, which Cargo prefers to `RUSTDOCFLAGS`. `cargo doc` reads no test code, so `lint-doc` ends with `scripts/lint-doc-tests.sh` (BUILD-T028), which runs `cargo check --all-targets` with every feature and under each of the same reduced sets, `scripts/rustdoc-test-wrapper.sh` running rustdoc on every test target with `--cfg test`, the private items and warnings denied, a link from a public item to a private one allowed. It works on a copy of the tree in `lint-doc-tests` under `CARGO_TARGET_DIR`, or `target`, a directory for each workspace that one run at a time holds (its `lock` directory), changed where an attribute is first on its line: `#[test]` becomes `#[cfg(test)]`, since rustdoc would drop the function, and `#[doc(hidden)]` comes off, since rustdoc reads no doc of a function marked so, nor of some other items; a path in its report is the same path in the tree. So the run over a library's unit tests also reads its hidden product items. The script copies `src`, `engine` and `tests`, and fails on a test target that reads a `.rs` file elsewhere. The caller's `RUSTFLAGS` reach rustc; rustdoc is not given the `-g`, `-O` and `-l` among them, which it refuses. Rustdoc reads no doc comment on some items in any build, a `fn` inside a function body and a `thread_local!` static among them; those are not checked. Link only to a public item; for a private one or one in another crate write plain code text. Run `cargo fmt` to apply
formatting using the standard defaults for the package's Rust 2024 edition.

`Cargo.toml` defines the package-wide lint policy:

- Forbid unsafe Rust and reject ignored `must_use` values. The engine inherits
  the workspace's `forbid`; the `rssig` package keeps its own copy of the
  table with `unsafe_code` at `deny`, which `src/lib.rs` raises to `forbid`,
  so the binary's startup probe (`src/startup.rs`, CLI-T019) alone allows it;
  the [repository check](#repository-checks)
  `only_the_startup_probe_allows_unsafe` keeps both true.
- Enable Clippy's default correctness, suspicious, style, complexity, and
  performance checks, retaining errors for correctness lints.
- Reject `dbg!`, `todo!`, and `unimplemented!` macros.
- Treat every warning as an error in `make lint` and CI.

Add stricter pedantic or restriction lints individually when they fit the
project. If a lint needs an exception, keep it local and explain the reason
with the lint attribute's `reason` field. Dependencies keep their own lint
policies; these settings apply to rssig's code.

### Decoders and encoders of names

`make lint-decoders` (TEST-T057, part of `make lint`) runs the tests of
`tests/repository/name_decoders.rs` that `cargo test` ignores, since they
compile the engine again. Its `--config` builds the test binary with
unoptimised dependencies, as these tests do not need them optimised
(BUILD-T051); in a target directory `cargo test` also uses, that builds the
dependencies a second time, once after a clean or a lockfile change, and keeps
both copies on disk. `der` sorts an RDN by insertion (LIMIT-T051) and has no
UniversalString (PATH-034), so a name is decoded only by `universal_string`,
and an extension that holds one by `set_order`. The check reads the MIR `rustc`
writes for the engine's library, which names an inferred or aliased type as
the type it is, and reports, outside the sites it lists:

- a decoder, called, taken as a value or returned by a function, of a type not
  in its list of types that hold no name (`NO_NAME`), a type parameter
  included;
- a set built from members or text;
- a listed generic helper that keeps the order it is given (`GENERIC`),
  instantiated with such a type.

A new decoder of a type without arguments that holds no name adds the type to
`NO_NAME`.

The same run reads each encode (TEST-T058): x509-cert holds a UniversalString
under a placeholder tag, and writes that tag in the DER and in the text it
gives of a name. `ENCODED` lists the sites that
may encode, each with its reason, and `WRITTEN` holds the spellings found.

The engine is read with every feature, with each set `make lint-features` lints and
as the product builds it (`retrieval`, no debug assertions); the application
depends on none of `der`, `spki` and `x509-cert`. The decoders and encoders are those of
the releases in `READ_FROM`, and `cargo test` fails when `Cargo.lock` moves one.
The check can still miss some decoders and encoders; TEST-T059 and TEST-T076 list them. The scan
`a_name_or_its_extension_is_decoded_only_in_order` stays, for what a
`cargo test` run sees.

## The order of work

AGENTS.md, "Code", has the order. The detail of each step:

| Step | Detail |
|---|---|
| fixture | the smallest that shows the behavior, under `tests/fixtures/`, with provenance in the manifest ([Fixtures](#fixtures)); pair a good file with a narrowly changed bad one. Never run a PE, MSI, CAB or script fixture, open an RDP one in a client, or install an MSIX or AppX one |
| case | in `tests/cases.json`, first. Pin `--time`, use `--no-system-roots` with explicit roots, and local CRLs, so that no clock, network, OS root or path is read |
| named test | under `tests/cli/`, for the fixture, argv, exit code and result: it calls `rssig::cli::run` with arguments and a captured writer, and never starts the binary. A check of the library alone goes under `engine/tests/` |
| failure | the intended one. A parser or setup failure is no evidence of a cryptographic one |
| change | the smallest that passes. A pinned expectation changes only by [its entry](decisions.md#pinned-expectations) |
| result | a field of the JSON gets its case and its Rust assertion before the schema grows |
| unit tests | for parser bounds and cryptographic invariants that no case can isolate |
| assumption | a case, fixture or validator rule that rests on one (a size cap, a point a request lists) has a test that fails when it stops holding |

No test command goes into the product CLI.

## Development cycle

Which checks a session runs should not depend on its prompt (BUILD-T022).
`make help` lists the targets a session types, with what each does. After
each edit run `make quick` (from half a minute to a minute with a warm
build): `cargo fmt --check` for the root package and the detached `fuzz/`,
`limbo/`, `pkits/` and `references/` crates, lockfile drift (`fuzz/check.sh`,
`scripts/lockfile-drift.sh` for each other one), `cargo test --locked --test
repository` (the [repository checks](#repository-checks)) and Clippy. It checks
only with commands `make lint` runs, besides those repository tests
(`quick_runs_only_what_lint_runs_besides_the_repository_tests`), so with CI's
toolchain a check that passes it cannot fail CI's lint jobs for a reason it
checks. CI installs the newest stable for every job but the fuzz job, which
runs nightly, and `msrv`, which builds on the
[MSRV](release.md#supported-toolchain). An older Clippy passes what a newer
one fails, so `make quick` ends with `scripts/toolchain-check.sh`
(BUILD-T060): when Cargo's version is older than the stable that `rustup check`
names, as a nightly or a beta with the same numbers is, or the Clippy it runs
is of an older release, it says so and how to update; when it cannot compare (no rustup, no
answer from the release server, no stable toolchain installed), it says that.
It fails nothing and installs nothing. The newest stable stands for the one
CI's Lint job ran: it is what that job installs on its next run, so a release
made since the last run is named before CI has run it. Before a
push a session runs `make quick`, the tests of what it changed and `make
pr-check` ([Checks before a push](#checks-before-a-push)), and none of the
heavy checks below (owner, 2026-12-23).
The release checklist is the exception: its session runs `cargo test
--locked` and `make lint` itself
([release.md](release.md#release-checklist)).
[CI](#ci) runs for each pushed head: `cargo test --locked` (every
test), `make lint` (formatting, Clippy also in
the release profile and under the reduced feature sets, the detached crates'
lockfile drift and unit tests), `make package-check` (each package built from
its packaged copy) and, for a pull request, `make verdict-report` (what a
change moves in what rssig accepts or rejects). A review starts at the push,
beside CI. Running one of these in a session is for finding why it failed.
`make limbo` and `make pkits` (the path validation against two corpora) are
not among them: CI runs each only for the paths its workflow lists
([CI](#ci)). CI also runs what has no local command: the
build on the MSRV (`msrv`), the
reduced-feature test runs of the `library-features` and
`verification-features` jobs, the first one's Clippy runs for
`thumbv7em-none-eabi`, Clippy for `aarch64-apple-darwin`
(BUILD-T024; `make lint` does not check the macOS target) and the run of the
release program with its stdout closed (`verify`).

## Checks before a push

`make pr-check` (BUILD-T033; `scripts/pr-check.sh`) checks what a script can
read of a branch's commit and pull request, so that a review does not have to.
It runs on the committed head, after the amend. Its tests are in
`tests/repository/pr_check.rs` and `tests/repository/forms.rs`.

| Read | It fails when |
|---|---|
| the branch | it holds other than one commit on `origin/main`, fetched, or shares no commit with it |
| the subject | it is not `<type>(<scope>): <TASK-ID> <description>` with a scope of `scopes.yml` and an ID of that scope, or `<type>: <description>`; the description starts in lower case |
| the message | a line starts with `#`; a backticked `snake_case` name is written by no tracked file but Markdown (a removed name goes without backticks) |
| the message and the description | a code block is not closed; a count of tests, cases or fixtures (one word may stand between, and a singular noun counts only after `1`; numbers in digits only) has no command in backticks on its line (`make`, `cargo`, `git`, `gh`, `bash`, `sh`, `grep`, `rg`, `python3` or a script's path); a field of the message over five lines is not a list |
| the changelog | the commit adds a line, which release-please alone does (`a_changelog_line_without_a_release_fails`) |
| the lists that only shrink | `tests/repository/task-documents.txt`, `task-entries.txt` or `task-entry-widths.txt` has a line added or raised (`a_list_that_only_shrinks_has_not_grown`) |
| the text files of the commit | a line is a conflict marker of git, `=======` alone included (`a_conflict_marker_left_in_the_commit_fails`) |
| the description | it is missing, is not [the form](../.claude/skills/pr-maintenance/SKILL.md), or is over [a limit](harness.md#size-limits); once out of draft, it has an open question, an item not shown, or a path the commit leaves alone (`shown: after merge, <task ID or check>` passes) |
| the pull request | its title is not the subject |

It prints, and does not fail, that main has moved, and whether `git merge-tree
--write-tree` (git 2.38) merges the two
(`a_branch_main_has_moved_past_passes_and_is_told`).

Before a merge, `scripts/ci-state.sh` answers three questions. Its tests are in
`tests/repository/ci_state.rs`:

| Command | Test |
|---|---|
| `wait`: the commit's `ci.yml` run and its checks are over and green | `the_state_of_a_commit_is_that_of_its_run_and_newest_checks` |
| `main`: the newest run of a push to main that was not cancelled passed | `the_state_of_main_is_that_of_its_newest_finished_push` |
| `verdicts <n>`: the description's `verdict_moves` names each move of CI's [verdict report](#verdict-report) and no other, a `covers` each newly accepted case, and nothing is open | `the_description_is_compared_with_the_report_of_its_head`, `a_description_is_compared_with_the_report_move_by_move` |

Just before the squash, `scripts/merge-check.sh` (BUILD-T070) runs the
`repository`, `manifest` and `spec` tests on the head merged with the main it
fetches: CI's run saw the main of its own start. Two pull requests that each passed turned main red
together (#443 and #449, repaired in #459). What each exit code means is in its
header. Its tests are in `tests/repository/merge_check.rs`. What it
leaves to main's own run is in its header too.

A field of the message is a paragraph or a labelled line (`Cases:`). Not read
for counts: the subject, code, the attribution lines, the owner's answers, a
description's ledger, and a number after `RFC`,
`PR`, `exit`, `code`, `version`, `step`, `round`, `item`, `section`, `rule`,
`stage` or `line`.

The title and description are those of the branch's open pull request, or,
when its name has none, of the one under the name of its upstream; an upstream
that is `origin/main`, or that the head has only gone past, is not asked for.
`PR_CHECK_DESCRIPTION=<file>` reads the description from a file instead,
before it is sent. `PR_CHECK_NUMBER=<n>` names the pull request, which must then be
read (`a_pull_request_given_by_number_is_read_or_it_fails`). With no pull request yet, the title is not checked. The script exits 1 when a check fails and 3 when none does but one could not
run, which it names; `make` reports either as an error.

CI runs none of this script: an edit of the description is checked by nothing
until the next run.

### A task whose number main took

`scripts/rename-task.sh CRL-T012` (BUILD-T034) gives a branch's new task the
first number that neither main nor the branch has, in every file the commit
changes, their names and the message, writes the scope's row of the number table
and amends (`the_script_gives_the_next_number_neither_side_has`). It runs before the rebase, while the ID names nothing of main's in
the tree, and refuses, changing nothing, a number main has not taken (`the_script_gives_the_next_number_neither_side_has`), a task
main had before the commit, a number the commit does not take, a second commit,
uncommitted changes, and a new file name that is taken (`the_script_changes_nothing_where_the_id_may_be_mains`).
The commit then holds no old number, and the rebase has the task list to put
together (`a_task_the_script_renames_leaves_no_old_number`). What it does not see is in
its header.

### After a rebase

With `PR_CHECK_REBASED_FROM=<head before the rebase>` the script prints what
the session needs to check its rebase (the `pr-maintenance` skill, "Rebase";
DOC-T060). git, 2.38 or later, merges that head with the new main
once more; the script compares the result with the head and judges nothing.
The tests are in `tests/repository/pr_check.rs`:

| Line | Test |
|---|---|
| `rebase: from <old> onto <main>` | each test of a fact below |
| `rebase: in conflict: <file>`, one line for each file git could not merge by itself, or `nothing` | `a_conflict_solved_by_hand_is_printed_with_its_diff` |
| `rebase: by hand: <file>`, one line for each file that is not as git's merge has it, or `nothing` | `a_change_slipped_into_a_file_git_merged_is_by_hand`, `a_clean_rebase_has_nothing_by_hand`, `a_renumbered_tasks_files_are_by_hand` |
| `rebase: the message changed:` and what `diff` prints, where it did | `a_renumbered_tasks_files_are_by_hand` |
| `rebase: read this whole, from git's own merge to the head:` and the diff of the files by hand | `a_conflict_solved_by_hand_is_printed_with_its_diff` |

None of these changes the exit code. These do:

| It fails, or is no pass, when | Test |
|---|---|
| `PR_CHECK_REBASED_FROM` names no commit, or one that stands on the head's main already | `the_head_before_the_rebase_is_one` |
| git or a tool gives no answer | `a_tool_that_fails_is_no_pass` |
| `PR_CHECK_RENUMBERED="CRL-T012=CRL-T013"`, the new tasks renumbered, holds what is no pair, or a new number that main has | `a_wrong_pair_fails` |
| the description holds the old number of such a task outside a pair, or none was read | `the_description_of_a_renumbered_task_is_read` |

It does not see (DOC-T049):

- an old head that was never pushed;
- a place that a task renumbered without `scripts/rename-task.sh` left under
  its old number, in a file that git merged by itself;
- a merge attribute in the tree's `.gitattributes` or in
  `.git/info/attributes`, `merge=union` for one: the check takes that merge for
  git's own. The caller's settings are left out
  (`the_callers_git_settings_do_not_decide_the_merge`).

## Mutants of the changed functions

`make mutants` (BUILD-T035; `tests/repository/mutants.rs`) runs
[cargo-mutants](https://mutants.rs) over the functions a branch changes and
lists each change to them that no test catches. It runs beside a review (the
`review-loop` skill, "Each review"), where it takes the place of mutants made
by hand, but for what it does not see (the list that ends this section): above
all a condition inside a macro call, such as `ensure!`. The tool is one to install, and nothing else needs it;
the target prints the command when it is missing.

A function is taken whole, with the functions nested in it, when a line of it
was added or changed, or one removed from inside it, since the branch left
`origin/main` (`MUTANTS_BASE` names another base), uncommitted and untracked
files included.
A mutant outside a function, in a constant's value, is taken when its own line
changed. Each mutant is built in a copy of the tree in the system's temporary
directory, and the unit tests and test targets of both packages run on it.
`tests/manifest.rs` and `tests/repository.rs` do not: they read the
repository's text, so they would catch a mutant by its spelling.

```sh
make mutants
make mutants MUTANTS_FILE=engine/src/parse/cab.rs
make mutants MUTANTS_FILE=engine/src/parse/cab.rs MUTANTS_FLAGS='--re walk_tables'
make mutants MUTANTS_FLAGS='--shard 0/4'
```

`MUTANTS_FILE` takes whole files, changed or not: for a pull request that pins
what existing code does and changes no function. `MUTANTS_FLAGS` goes to
cargo-mutants; `--re` keeps the mutants whose name, as `cargo mutants
--workspace --list` prints it, matches, and with them every mutant that
deletes a field of a struct expression, which version 27.1.0 does not filter.
Both variables are split at blanks and take no quotes: write `.` for a blank
in a pattern, and `$$` for `$`, which make reads itself. The run fails when a
file has no mutant or the flags leave none.

The run first builds a copy with nothing changed, times each test there, and
tests the copy. A mutant meets the quick tests, and then, when they all pass,
those that took half a second or more (BUILD-T081; `scripts/mutants-cargo.sh`).
It ends at the first test program that fails, and one that no test catches
takes every test, so a missed mutant costs the most. Start the run
in the background. cargo-mutants prints the time of each mutant it lists, and
of the others too with `MUTANTS_FLAGS='--caught --unviable'`: on four cores,
with cargo-mutants 27.1.0 and Rust 1.100.1, `make mutants` took about 165
seconds for a missed one, 15 to 35 seconds for a caught one, 1 second for a
change that does not compile, and 7 minutes for the copy with nothing changed
(2027-01-01).
`--shard` splits a long run in parts. The run ends by
printing where its lists and logs are; it keeps those of the run before it as
`mutants.out.old` beside them and removes older ones, so copy each part's.

A run that was stopped goes on when it is asked for again: what it caught, and
what did not compile, is then in `previously_caught.txt` and not tried again.
A build or test that failed for want of disk or memory counts there as well:
after one, remove the file the run names and start afresh. It starts afresh by itself when a file, one of the three variables, cargo-mutants or
Cargo has changed since, and always with `--shard`, which would cut other
parts. The tests are not divided with a flag that hands Cargo a filter or
leaves it no copy to time them on (`UNDIVIDED` in `tests/repository/mutants.rs`). A `runner` of your own for the
host's target hides the one that times the tests, and the run then fails at the
start: unset it.

A copy leaves out what git ignores, and also a tracked file that a personal
rule ignores (`.git/info/exclude`, or git's global excludes): a test that reads
one then fails with nothing changed.

The run ends with status 0 whatever it lists, and fails when a test fails with
nothing changed. Each line `MISSED` is one of these:

- **a test gap**: add the case or test that fails on it;
- **code that decides nothing**: take it out;
- **no gap**: the mutant gives the same outcome for every input. It is left;
- **code this build leaves out** (below): this run cannot tell. Look for the
  test under the build that compiles it; with none, it is a test gap.

A gap in a function the branch touches but in a line it does not is a task
when it is not fixed (the `review-loop` skill). A `TIMEOUT` is a mutant
that made the tests, both halves together, run five times as long as they do, most often a loop
without an end, and counts as caught.

What it does not see:

- anything inside a macro call, so no condition of an `ensure!` or a
  `matches!`: a parser's checks are most often such conditions. Until
  BUILD-T063, break those by hand;
- code the default features of a test build leave out, such as `fuzzing`, a
  build without `std` or another system's: its mutants are all listed;
- a method or associated function named `new`, an `impl Default` and an `unsafe fn`, which the tool
  never mutates: a branch that changes nothing else is told that no function
  differs;
- a removal just above a function, such as that of its first `#[cfg]`
  attribute, which counts as outside it;
- that a test caught a mutant by its spelling: some that do run read the
  engine's source, such as `product_code_reads_nothing_out_of_details`;
- documentation tests, which do not run, and the repository checks, which are
  not mutated: [`make break-conditions`](#breaking-each-condition-of-a-check)
  is for those;
- a helper of tests under `#[cfg(all(test, ...))]` inside a product file,
  which the tool takes for product code. `tests.rs` and `tests/` are left out;
- what the tool never changes: a literal, a match arm's pattern, an
  argument. An empty list is no proof that the tests hold every rule.

## Measured figures

A change that removes or loosens a bound on the time, memory or work a file
can cost, or whose task says a figure of time, memory or work must be met,
follows four rules. Its figures are at least the time and the memory of the
costliest input rssig accepts with the change.

1. **The task states the bound** before the figure is measured.
2. **The figures can be produced again from the tree.** The inputs, the worst
   cases among them, are fixtures or built by a test, and a test or a
   documented command gives each figure. Scratch files are no evidence. Two
   trees measured side by side each have a target directory
   (`CARGO_TARGET_DIR`): with one shared, cargo can run one tree's binary for
   the other.
3. **A fresh subagent that did not write the change judges it**, before the
   merge, at the head that merges or one that differs by wording or a rebase
   alone:
   - does each figure, produced again, meet the bound;
   - is the bound one to accept, against main's costliest accepted input and
     the references;
   - is anything that only removed code held down left without a bound.

   Its judgement is the `shown` of a `done_when` item in the description and part of the merge
   report. What it does not pass is fixed first. A bound changed after the
   figure is known goes in `decided_without_asking`, and is judged again. The
   judgement is the agent's, and is not asked first (owner, 2026-12-22).
4. **What a removal exposes is fixed first.** What only the removed check or
   limit held down is fixed before the removal merges, each its own task. One
   left for later is a task that the removal's pull request names, with the
   reason it is safe to leave.

## Running tests

Run the complete native and specification suite with:

```sh
cargo test --locked
```

The workspace's `default-members` are both packages, so this runs the engine's
(`engine/`, `rssig-engine`) and the application's (`./`, `rssig`) tests. For
one of them, use `-p rssig` or `-p rssig-engine --features retrieval`: the
engine's CRL retrieval module and its tests are behind the `retrieval`
feature, which is not an engine default and is built in the workspace run only
because the application enables it. Plain `-p rssig-engine` leaves them out.

`cargo test` compiles every dependency optimised
(`[profile.test.package."*"]` in `Cargo.toml`, BUILD-T051), so the tests that
check many signatures run faster; the two packages' own code stays
unoptimised, and debug assertions and overflow checks stay on everywhere. The
first test build in an empty target directory, or after a lockfile change,
takes longer for it: 327 s and not 170 s, where `cargo test --locked --test spec`
then took 75 s and not 209 s (four busy cores, 2026-12-23). `cargo build`,
Clippy, `cargo doc` and `cargo package` use the `dev` or `release` profile,
which the setting does not reach, nor the detached `fuzz/`, `limbo/`,
`pkits/` and `references/` crates, each with a manifest of its own.

Feature-boundary checks run separately in CI, one package at a time so that
the application's feature requests never unify into the engine's. Two jobs
share these commands (see [CI](#ci)):

```sh
rustup target add thumbv7em-none-eabi
cargo clippy --locked -p rssig-engine --lib --no-default-features --target thumbv7em-none-eabi -- -D warnings
cargo clippy --locked -p rssig-engine --lib --no-default-features --features xml --target thumbv7em-none-eabi -- -D warnings
cargo clippy --locked -p rssig-engine --lib --no-default-features --features verify-core --target thumbv7em-none-eabi -- -D warnings
cargo test --locked -p rssig-engine --no-default-features --features verify-core
cargo test --locked -p rssig-engine --no-default-features
cargo test --locked -p rssig-engine --no-default-features --features xml
cargo test --locked -p rssig-engine --no-default-features --features std
cargo test --locked -p rssig-engine --no-default-features --features msi
cargo test --locked -p rssig-engine --no-default-features --features appx
cargo clippy -p rssig-engine --all-targets --locked --no-default-features --features msi,appx -- -D warnings
cargo test --locked -p rssig-engine --no-default-features --features verify
cargo test --locked -p rssig-engine --no-default-features --features retrieval
cargo test --locked -p rssig --no-default-features --features crl-fetch
cargo test --locked -p rssig --no-default-features --features system-roots
cargo test --locked -p rssig --no-default-features --features cli
```

The bare-metal check compiles the library and its production dependencies on a
target without `std`; it does not execute fixtures on that target. Host tests in
`engine/tests/parse_core.rs` exercise the same parser API, typed errors, borrowed signer
encodings, and known PE digests in parser-only builds. The maximum `e_lfanew`
fixture pins rejection of malformed offsets without 32-bit arithmetic overflow.
`engine/tests/parse_text.rs` checks script/RDP canonical bytes, encoding/BOM behavior,
WSH insertion positions, untrusted RDP coverage, truncations, and XML gating
in both parser-only and XML-enabled builds. The default suite continues to run every CLI, domain, crypto, and spec test.

Every fixture regression is an individually named Rust test. `tests/cli/pe.rs`
and `tests/cli/msi.rs` contain the migrated cases, with their exit codes,
error identities, diagnostics, exact array lengths, and serialized domain fields
preserved. Rust/Cargo reports each named test directly. Separately, `tests/spec.rs` uses
Serde to load `tests/cases.json` and invokes the same CLI library for every
declarative case. Neither path spawns a child process.

`tests/cli/parse.rs` and the specification cases that run `parse` cover the inspection
contract: good/tampered PE pairs, unknown envelope algorithms, opaque certificate
choices, standalone/truncated CMS, ordered failures, and command diagnostics.
The standalone CMS pair is extracted from `good-pe64.exe`; its bad counterpart
loses only the final byte. `parse-unknown-digest.exe` changes only the outer
SignedData digest OID, unlike the existing signer-algorithm fault fixture.
Tests consume these committed artifacts and never regenerate them. Parse tests
need no roots, CRLs, or validation time because they perform no authentication;
paired verification assertions use explicit options and a pinned time.

The binary passes process arguments, stdout, and stderr to the public
Clap-based `rssig::cli::run_process` entry point, a thin wrapper of
`rssig::cli::run_with_writers`; stdout comes from the binary's startup probe
(`src/startup.rs`), which hands over the reason instead when stdout was
closed or not open for writing at start (CLI-T019), and whose own unit tests
run with `cargo test` as the `rssig` binary's tests. That function takes argv
including the program name and separate writers, returns an exit code, and never
calls `process::exit`. `rssig::cli::run` remains a convenience entry point that
captures both streams in one writer.
Tests exercise the actual parser and command implementation in-process:

```rust
let mut stdout = Vec::new();
let mut stderr = Vec::new();
let exit_code = rssig::cli::run_with_writers(
    ["rssig", "--help"], &mut stdout, &mut stderr,
).unwrap();
assert_eq!(exit_code, 0);
assert!(stderr.is_empty());
assert!(String::from_utf8(stdout).unwrap().contains("Usage:"));
```

`tests/cli_interface.rs` tests help/version, invalid arguments, conflicting verification options,
configuration errors, multiple inputs, and writer failures. Fixture tests use
pinned validation times without changing process-global cwd
or environment. The committed PE/MSI artifacts are data, never executed. The
public domain types must deserialize captured verification reports.

The `rssig test --cases ...` product subcommand is removed. The JSON suite and
its schema remain the portable specification. Use
Cargo filters to run one regression or group:

```sh
cargo test --locked --test cli pe::tampered_image -- --exact
cargo test --locked --test cli msi::
cargo test --locked --test cli_interface
```


## Test entry point and the portable specification

`cargo test --locked` is the single entry point for every test; the
workspace's default members run both packages. CLI tests call
`rssig::cli::run` or `run_with_writers` in-process with an argument array and
captured writers, never a child process; engine
tests call the `rssig_engine` API directly. Fixtures, cases and the manifest
under `tests/` are shared by both packages: there is one fixture directory,
and the engine's tests read it as `../tests/fixtures`. Tests are not packaged;
`make package-check` checks that each packaged crate builds.
`tests/cases.json`, its schema, the fixtures and the manifest are the portable
specification another language could implement the CLI from; do not add test
commands to the product CLI. Prefer stable codes, stages and serialized
fields over prose. Commands, layout, coverage and CI are in
[testing.md](testing.md).

## Test layout

| Where | Package | What |
| --- | --- | --- |
| `tests/fixtures/`, `tests/cases.json`, `tests/fixtures/manifest.json` | shared | The portable specification and its fixtures, read by both packages; the engine reads the fixtures as `../tests/fixtures/`. |
| `tests/cli.rs`, `tests/cli/`, `tests/cli_interface.rs`, `tests/spec.rs`, `tests/manifest.rs` | `rssig` | CLI behavior, the JSON specification runner and manifest consistency, through `rssig::cli`. |
| `tests/repository.rs`, `tests/repository/` | `rssig` | [Repository checks](#repository-checks): committed files no product code reads, such as the project skills' frontmatter, and source conventions such as text-only anyhow contexts. |
| `src/crl.rs`, `src/roots.rs`, `src/cli.rs`, `src/cli/` unit tests | `rssig` | The default HTTP CRL source, OS root adapter, CLI internals, and the agreement of the runner's `PATH_OPTIONS` with the private Clap definition. |
| `src/startup.rs` unit tests | `rssig` (the `rssig` binary's tests, `cargo test --bin rssig`) | The binary's startup probe of stdout: that its constructor ran before `main`, and how it classifies a descriptor (CLI-T019). |
| `engine/tests/*.rs` | `rssig-engine` | The library API without the CLI: parsing, inspection, verification, policy, logging and trust loading. |
| `engine/tests/result_members.rs` | `rssig-engine` | What `verify` cases asserted of members `rssig verify` does not print, asserted of the library's result on the same file and options ([Assertions that left a case](#assertions-that-left-a-case)). |
| `engine/src/tests.rs`, `engine/src/tests/`, module unit tests | `rssig-engine` | Engine internals and the ignored fixture generators. |
| `engine/src/tests/doc_examples.rs`, `src/tests/doc_examples.rs` | each its own (doc tests, under `cfg(doctest)`) | The Rust examples of the documents, run as doc tests (TEST-T050): the engine runs those of `README.md`, `docs/library.md` and `docs/logging.md`, the `rssig` package those of this document, which drive its CLI. See [Repository checks](#repository-checks), "Documentation examples". |

`rssig::cli::run` captures combined output;
`run_with_writers` takes separate stdout/stderr sinks and is used by
stream-contract tests; the binary calls `run_process`, which wraps it with the
exit-2 mapping of a writer failure and, given an `UnwritableStdout` from the
startup probe in place of stdout, exits 2 without running (CLI-T019), so
`main` needs no test of its own
(`tests/cli_interface.rs` keeps it one call). Neither exits the calling process.
Tests do not change the working directory and must not require another
language or runtime.

Example fixture-first regression, the body of a `#[test]` function under
`tests/cli/`:

```rust
let input = format!("{}/tests/fixtures/bad-image-digest.exe", env!("CARGO_MANIFEST_DIR"));
let mut stdout = Vec::new();
let code = rssig::cli::run(
    ["rssig", "verify", "--integrity-only", "--time", "1800000000", &input],
    &mut stdout,
).unwrap();
let report: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
assert_eq!(code, 1);
assert_eq!(report["results"][0]["error"]["code"], "image_digest_mismatch");
```

## Packaged crates

Tests run from the repository, not from a packaged crate. There is one fixture
directory, `tests/fixtures/`; the application's tests read it as
`tests/fixtures/...` and the engine's as `../tests/fixtures/...` (the layout
of [authenticode-rs](https://github.com/google/authenticode-rs), whose tool
reads its library's test data the same way and whose library package excludes
it). Each package lists what it publishes (`include` in its `Cargo.toml`):
its sources and licence files, without tests, a test module or tree under `src`
(the engine's `src/tests.rs` and `src/tests/`),
documentation or repository housekeeping. [Release support](release.md#packaged-crates)
lists what each ships, and a [repository check](#repository-checks) fails on
anything else.

`make package-check` runs `scripts/package-check.sh`, which builds each
packaged crate (what `cargo package` produces, not the workspace source) from
its own files, every build a `cargo package --locked` with its verification
build, run from the repository root whatever directory it starts from (so
Cargo reads the repository's configuration; relative paths in `CARGO`,
`RUSTC` and `CARGO_BUILD_RUSTC` are made absolute first), stopping at the
first that fails:

| Package | Features | Target |
| --- | --- | --- |
| both (`--workspace`) | default | host |
| `rssig-engine` | all (`--all-features`), the test-only `chain-harness`, `path-differential`, `crl-differential`, `revocation-crosscheck` and `fuzzing` included | host |
| `rssig-engine` | each reduced set below, with `--no-default-features` | below |

| Engine features (`--no-default-features --features`) | Host | `thumbv7em-none-eabi` |
| --- | --- | --- |
| none | built | built |
| `xml` | built | built |
| `std` | built | |
| `msi` | built | |
| `appx` | built | |
| `msi,appx` | built | |
| `verify-core` | built | built |
| `retrieval` | built | |

The reduced sets, each with the `cfg` code it compiles and no other build here
does, are listed in `scripts/package-features.txt`, which the script reads,
with the reason for each. They include every set the CI jobs
`library-features` and `verification-features` build or type-check (the
second's `verify` is the default build). The
`thumbv7em-none-eabi` builds generate code but link nothing, and are skipped
with a message where the rustc of Cargo's toolchain lacks the target (`rustup
target add thumbv7em-none-eabi`), as in CI's `package` job, which installs
only the host target (BUILD-T011). Which rustc it asks: `RUSTC`, else
`CARGO_BUILD_RUSTC`, else the `rustc` beside a `CARGO` path, else `rustc` on
`PATH`, given a `+toolchain` right after Cargo in `CARGO` as
`RUSTUP_TOOLCHAIN`, as rustup gives it to the rustc Cargo runs (a rustc that
cannot be asked, or prints nothing, is reported as such); a `build.rustc` in a
Cargo config is not read. `CARGO` may be several words (`cargo +1.89.0`),
split but never globbed, or a path alone with blanks in it. A feature
combination (`all(feature = "path-differential", not(feature = "std"))`, say)
is built only where a listed set has it (BUILD-T012). The application is built
from its packaged copy with its default features only (BUILD-T013).

Cargo runs with a private `CARGO_HOME`, `package-check-home` in the target
directory (`CARGO_TARGET_DIR`, a relative one taken from the caller's
directory, else the root's `target/`; a `build.target-dir` in a Cargo
configuration is not read), so a package that an earlier
run extracted into a registry's `registry/src` (an old `rssig-engine-0.2.0`,
which `cargo package` then built against instead of the one just packaged)
cannot be read: the extractions of `rssig-*` in that home are removed before
every run, and only those, so the published crates it extracted keep their
paths and are not rebuilt each time. It links the caller's registry index,
downloaded crates and Cargo configuration, so a run needs no more network
than before (where the caller has no registry, Cargo downloads into the
private home, which keeps what it downloaded), and never writes through the
caller's `registry/src`
(BUILD-T020; `the_package_check_runs_cargo_with_a_private_cargo_home`).
Linking the caller's registry and configuration has edges, tracked with the
cycle's remaining steps (BUILD-T022, [its record](tasks/build-t022.md)): the
home is shared by every run with the same target directory, with no lock; its
package-cache lock is its own, not the caller's; a relative path in the
caller's `config.toml` resolves against it; Cargo's automatic cleanup of the
private home may drop downloaded crates from the caller's cache; and neither
a `build.target-dir` in a configuration nor `CARGO_BUILD_TARGET_DIR` moves
the home (BUILD-T022 tracks all five).

CI runs `make package-check` in the `package` job. It fails when library or
binary source that any of those builds compiles reads a file outside its
package (a fixture, say: found in PATH-T028's review), an `include_bytes!`
under `cfg(not(feature = "msi"))` included (BUILD-T010). It builds no tests or
doc examples: the engine's doc examples read the shared fixtures too, so like
the tests they run from the repository (`cargo test --locked` runs them). From
an empty target directory on four cores it takes about 100 seconds with the
`thumbv7em-none-eabi` builds, against about 45 for the two builds it replaced;
with the dependencies already built, about 15 seconds.

A [repository check](#repository-checks), run by `cargo test --locked`, fails
when an engine feature is in no host set and not covered, the file names one
that is not a feature, it drops one of the sets of CI's two library jobs (copied
into the check; BUILD-T014 would read them from the workflow), or the table
above differs from the file.

### Verdict report

`make verdict-report` (optionally `VERDICT_BASE=<ref>`, default
`origin/main`) runs the head's `tests/cases.json`, fixtures and specification
runner through the base's verifier and through the head's, once as written and
once with `--signatures any` added after `verify` (a case that already sets
`--signatures` keeps its own), and prints each case whose exit code, `ok`, or
any input's error code or stage moves, REJECT-TO-ACCEPT first, per input
(`scripts/verdict-report.sh`, TEST-T031). It is offline and never
part of `cargo test --locked`. CI makes it for the head of every pull request
([CI](#ci)), and the job's log holds it: `scripts/ci-state.sh verdicts`
compares a description with it ([Checks before a push](#checks-before-a-push)).

The base is the merge-base of `VERDICT_BASE` and `HEAD`. A case that panics
is recorded as its verdict, with its message. If the head's runner does not
compile against the base's library, the base runs its own runner on the head's
cases. That fallback rejects the whole file if the head added a case field
(the suite denies unknown fields); a runner older than TEST-T031 also loses
its report on any panicking case and skips the `--signatures any` pass with a
message. The script marks its runs with
`RSSIG_VERDICT_RUN=1`; without it, `RSSIG_SPEC_EXTRA_ARGS` is ignored and a
panic fails the run as usual.

It compares only what the cases run, and a case that sets `--signatures`
itself runs only under that value in both passes. A case the runner does not run (one that
would use the built-in CRL source) is counted in the report's first line but
not compared, and a fixture no case reads is not covered; TEST-T032 tracks
both. An empty REJECT-TO-ACCEPT section therefore covers the cases, not every
input.
The comparison itself is unit-tested by
`verdict_changes_list_a_newly_accepted_case_first` in `tests/spec.rs`.

## x509-limbo harness

`make limbo` (TEST-T028) runs every case of the
[x509-limbo](https://github.com/C2SP/x509-limbo) corpus through rssig's path
validation and through plain webpki, and reports agreement with limbo's
expected results. It needs the network or a downloaded corpus, so it is never
part of `cargo test --locked` or `make test`; the `x509-limbo` workflow runs it
in CI (below). What
each side is asked, how a case is judged, and the triage of the latest run are
in [x509-limbo harness](limbo.md).

```sh
make limbo                                   # download the pinned corpus
make limbo LIMBO_CORPUS=path/to/limbo.json   # or a local file
make limbo LIMBO_CORPUS=path/to/x509-limbo   # or a checkout's limbo.json
```

`limbo/run.sh` pins the corpus: the C2SP/x509-limbo commit it downloads
(`LIMBO_COMMIT`) and the SHA-256 the file must have (`LIMBO_SHA256`), checked
for a downloaded and a local corpus alike; a different file fails with exit
2. To run another revision on purpose, set both, and move the pins in
`limbo/run.sh` with the triage that reviews it. The download is kept in
`target/limbo/` and reused while its digest matches.

The run writes `target/limbo/summary.md` (totals, agreement per group for
rssig and for webpki, then the full fail-open, fail-closed, not-read,
not-judged, rssig-and-webpki and panic lists, a not-read or panicking case with
its reason) and `target/limbo/results.jsonl` (one JSON object per case:
`id`, `group`, `expected`, `features`, `max_chain_depth`, `rssig` and
`webpki` verdicts with rssig's error code, and the `class`), and prints the
totals. It exits 1 if either side panicked on a case, or a case could not be
read (an unknown `expected_result`, `validation_kind` or time format, a PEM it
cannot decode, or a panic in the harness itself). An unread case and an rssig
panic have no verdict and are listed, never judged; so is a case rssig
accepts and limbo rejects on which webpki panicked. A release build takes about 15
seconds. Nothing it writes is committed.

The harness is the detached crate `limbo/`, like `fuzz/` outside the
workspace, with its own `Cargo.lock`. It reads rssig through the engine's
test-only `chain-harness` feature (`harness::verify_chain`), and runs with
the test-only `path-differential` and `crl-differential` features, so every
case's search is also made by rssig's own builder and every CRL of a case
that the trust step loads (its issuer names a root or a supplied
certificate, and x509-cert decodes it) is read by both CRL readers, and any
difference is an rssig panic
([path differential](#path-differential), [CRL differential](#crl-differential));
no such feature is in a product build; `engine/tests/chain_harness.rs` checks that it gives a signed file's chain
the path (`CertificatePath`) the file's signature gets, and the `verify_chain` fuzz target
covers it.
`make lint` runs `make limbo-lint`: `scripts/lockfile-drift.sh limbo` (the
check `fuzz/check.sh` makes for `fuzz/`), rustfmt and Clippy on the
crate, then its unit tests (`cargo test`, no corpus needed), so an engine change that breaks the harness, or a
change to how it classifies a case, fails Lint without the corpus. Resynchronize `limbo/Cargo.lock` after changing the root lockfile as
[fuzzing](fuzzing.md#maintenance) describes for `fuzz/`, with `limbo` in
place of `fuzz`. `make limbo` runs the crate's unit tests too.

`limbo/triaged.txt` lists every case of the triage in
[x509-limbo harness](limbo.md#fail-open) with its class (case IDs only, no
corpus data): the fail-open cases, and the cases outside `bettertls` that
webpki rejects only for the peer name. A test of the crate fails when it and
the two tables of docs/limbo.md disagree. `make limbo` compares the run with
it (`LIMBO_TRIAGED`, set empty to skip), and the list is exact. Each of these
fails the run and is printed as a `triage problem:` line:

- rssig accepts a case limbo rejects that the list does not name;
- a listed case no longer needs triage (rssig rejects it now, say), or is
  not in the corpus: its line would otherwise stay as a standing allowance;
- webpki's path check no longer accepts a listed case, which makes it an
  rssig-only acceptance, or does not reject one of class 6, an rssig-only
  acceptance a decision entry allows;
- webpki's name check no longer rejects a case listed as name-only.

A change that moves any of these therefore updates the triage in the same PR:
the row in docs/limbo.md (a fixed case becomes class 1 there) and the line in
`limbo/triaged.txt`.

The `x509-limbo` workflow (`.github/workflows/limbo.yml`, TEST-T034) runs
`make limbo` on a pull request or a push to `main` that touches `engine/`,
`limbo/`, the root `Cargo.toml` or `Cargo.lock`, the `Makefile`,
`scripts/lockfile-drift.sh` or the workflow, weekly (Mondays 04:41 UTC), and
by manual dispatch. It keeps the pinned corpus in the Actions cache, keyed by
its commit (`limbo/run.sh` checks the digest of the cached copy too, and
names a download only once its digest matches), and uploads `summary.md` and
`results.jsonl` as the `limbo-report` artifact for 14 days. It fails on a
panic, an unread case or a triage problem, when a run accepted a case
without comparing an accepted search in the path differential, when a run
with cases carrying CRLs compared no CRL reading in the CRL differential, and
when the report has no triage section (the comparison did not run).

## NIST PKITS harness

`make pkits` (PATH-T038) runs every test of NIST's Public Key
Interoperability Test Suite through rssig's own path builder and webpki,
with the [path differential](#path-differential) on, and through rssig's
trust step with the test's CRLs, and reports agreement with PKITS's expected
results. It is not part of `cargo test --locked` or `make test`; the
`NIST PKITS` workflow runs it in CI (below). What each layer is asked, how a test is judged and the triage
are in [NIST PKITS harness](pkits.md).

```sh
make pkits                                  # download the pinned test data
make pkits PKITS_CORPUS=path/to/PKITS_data  # or a directory with certs/ and crls/
make pkits PKITS_CORPUS=PKITS_data.zip      # or NIST's archive
```

The tests are the committed table `pkits/expected.tsv` (each test's section
number, expected result, the reason for a rejection, and its files). The
test data is not committed: `pkits/corpus.sha256` pins the SHA-256 of each of
its 578 files, and `pkits/run.sh` checks every file of a download, a
directory or an archive against it before anything runs, and names a
download only once every digest matches. Without `PKITS_CORPUS` it downloads
the files from the copy pyca/cryptography vendors, at the commit it pins,
into `target/pkits/`, and reuses them while they match.

The run writes `target/pkits/summary.md` (totals, what the path differential
and the CRL differential compared, a table per section, every verdict by section and reason, and the
lists, with the rows judged against the harness's own reading apart) and
`target/pkits/results.jsonl` (one JSON object per test: its expected result,
with `local` true, a `pkits` field that starts with `~` and a scope of its
own when that result is the harness's reading, the verdict of each layer
with its message, its class and what each differential compared for it). It
exits 1 on a difference between the two builders, a panic (a CRL
differential's difference is one), a test it cannot read, a search the
differential did not compare, a run whose CRLs the CRL differential compared
none of, or a disagreement with
`pkits/triaged.txt`; 2 on its own errors. A release build takes a few
seconds.

The harness is the detached crate `pkits/`, like `fuzz/` and `limbo/` outside
the workspace with its own `Cargo.lock`. It builds the engine with the
test-only `chain-harness`, `path-differential` and `crl-differential`
features (a CRL differential's difference is a panic, which fails the run,
as does a run with CRLs that compared no CRL reading) and calls
`harness::compare_paths_reported` and
`harness::verify_chain_without_signer_usage`; neither feature is in a product
build. `make lint` runs `make pkits-lint`: `scripts/lockfile-drift.sh pkits`,
rustfmt, Clippy and the crate's unit tests, which need neither the test data
nor the network: the table and the triaged list parse, every file the table
names has a pinned digest, every reference of the triaged list is a decision
entry or an open task, and the list equals the tables of docs/pkits.md.
Resynchronize `pkits/Cargo.lock` after changing the root lockfile as
[fuzzing](fuzzing.md#maintenance) describes for `fuzz/`, with `pkits` in
place of `fuzz`.

`pkits/triaged.txt` lists every test on which rssig's verdict differs from
its expected result (PKITS's, or the harness's own reading for 4.15.2 to
4.15.10, where neither PKITS nor a requirement it tests settles one), with
its class (fail-open, fail-closed, or rejected for another
reason than PKITS names), rssig's verdict, and the decision entries and tasks
that explain it. The list is exact, as limbo's is: a test that differs and is
not listed fails the run, and so does a line whose test no longer differs, or
differs in another class or with another verdict. A difference between the
two builders is never listed: it fails the run until the builder is fixed.

The `NIST PKITS` workflow (`.github/workflows/pkits.yml`, BUILD-T019) runs
`make pkits` when the paths it lists change, weekly and by manual dispatch, as
the `x509-limbo` one runs `make limbo`: the corpus is kept in the Actions
cache by the commit `pkits/run.sh` pins, the report is the `pkits-report`
artifact, and a report with no triage section fails it.

## Reference harness

`make references` (TEST-T084) asks OpenSSL and Bouncy Castle about what each
case of `tests/cases.json` holds, and compares where they differ from rssig
with the committed `references/differences.txt`. No CI job runs it, and no
other test or build needs either reference. It needs git, a C compiler, make,
perl and a JDK.

`references/run.sh` takes each reference from its clone at the repository root
([Reference sources](decisions.md#reference-sources)), which must be at the
commit it pins and without a change, or fetches that commit. It builds them
under `target/references/`, outside the clones, and keeps the builds, the
`openssl` command (`build-openssl-<commit>/apps/openssl`) among them.

The harness, the detached crate `references/`, takes the signature out of the
file with the engine's container parsers, so neither reference reads a Windows
format. Each signature, nested one, timestamp token and countersignature is a
part, and a reference accepts a case when it accepts the parts that rssig's
`--signatures` policy asks for. rssig's verdict is the one the case expects.

| Setting | OpenSSL (`references/openssl.c`) | Bouncy Castle (`references/BouncyCastle.java`) |
|---|---|---|
| signature | `CMS_verify` | `SignerInformation.verify` of each signer |
| countersignature | `PKCS7_signatureVerify`, since `CMS_verify` asks for a contentType | `getCounterSignatures`, then as a signature |
| timestamp token | `TS_RESP_verify_token` on the parent's signature | `TimeStampToken.validate`, and its imprint compared |
| roots | the case's alone, self-signed or not (`X509_V_FLAG_PARTIAL_CHAIN`) | the case's alone, in the command's order |
| policies | processed (`X509_V_FLAG_POLICY_CHECK`), with rssig's inputs (PATH-027) | its default, the same |
| path time | the timestamp's, or `--time` | the same |
| revocation | in a second pass at `--time`, of every certificate below the root, with the case's CRLs and all that its source can answer; none with `--no-revocation` | the same, by its `X509RevocationChecker` |
| usage | code signing (`X509_PURPOSE_CODE_SIGN`), timestamping; none for RDP, whose choice of usages (RDP-003) is no purpose of either | timestamping alone (`TSPUtil`), as it has no check for code signing |
| path length | its default, 100 | its default, five that are not self-issued |

A root or a CRL that a reference cannot read is left out for it, as if the
case named none: a refusal can then be a missing root or CRL.

`--integrity-only` asks neither for a path or revocation. What a reference
checks with a signature it still checks: Bouncy Castle a token's time and
extended key usage, and a certificate's validity at the signing time. A case
that cannot be compared (a command or a file refused before its signature is
judged, a CRL retrieval that failed, a batch, a command that verifies nothing) is counted under its reason,
and named in `target/references/run/summary.md`, as is a case with a
signature the harness cannot take apart, which rssig refuses or sets aside.

A line of the list holds the case, rssig's verdict, the step at which each
reference refuses it (`signature`, `path`, `revocation` or `usage`) or
`accept`, and the decision entries that allow the difference or the open tasks
that are to decide it. The run fails (exit 1) on a difference that is not
listed, a listed one that is gone and one whose verdict changed, and stops
(exit 2) when a reference left a part unanswered. A change to a case, an entry
or a task that touches a line fails `make references-lint`, part of
`make lint`, which reads the list and runs neither reference.
Resynchronize `references/Cargo.lock` as `pkits/`'s.

## Path differential

webpki 0.103.16 runs beside rssig's own path builder (PATH-T028,
[path builder](path-builder.md)), the one production uses since PATH-T029,
on every path search a test makes and on every root a test loads, through
the engine's test-only `path-differential` feature
(`engine/src/trust/differential.rs`). Every test build enables it: the
engine's tests through the self dev-dependency in `engine/Cargo.toml`, the
application's through its dev-dependency on `rssig-engine`, and the detached
`fuzz/`, `limbo/` and `pkits/` crates in their own manifests. Each test
crate's guard (the `common/crosscheck.rs` files and
`engine/src/tests/crosscheck_active.rs`) fails the build without it, in debug
and release alike. No product build enables it, and no product build
compiles webpki's builder (`webpki_path.rs`).

Root loading (`TrustStore::add_roots`, `TrustStore::from_system_roots`) reads
each root with rssig's builder and compares the result, Ok or the error text,
with webpki's reading of the same root (`compare_root`), whether the root is
accepted or refused. In `TrustStore::verify`, rssig's builder builds the
path and its result is the one used. The differential:

1. before the search, reads the signer and the configured roots with webpki
   too, and compares Ok, or the signer's whole report and a root's error
   text, with rssig's builder's (a difference panics before the search);
2. during rssig's builder's search, records each candidate path it offered
   rssig's check and the verdict the check gave it;
3. after it, runs webpki on the same input, replaying those verdicts instead
   of running the check (which retrieves CRLs and logs);
4. compares the candidates offered, one by one (each intermediate's DER,
   byte for byte, and the roots the anchor stands for), their number, and the
   result: the accepted path (likewise), or the decisive failure, every
   rejection in order and the whole report (code, stage, details and
   message), and the signature checks and hashed octets of each builder
   (what rssig's check did during the search set apart). A message names a
   certificate by a SHA-256 prefix and length.

**The predicted differences of reading (PATH-027, PATH-045).** rssig processes the four policy
extensions, which webpki 0.103.16 rejects when critical, while it reads the
certificate: a [predicted difference](glossary.md), typed in the
differential as `PredictedDifference::CriticalPolicyExtension`, as the CRL
differential types its own.
Where the signer or a candidate has one, so that the two read it otherwise
(`PredictedDifference::of`, from `rssig_path::readings`: one reads it and the other does not, or each fails
with another error, as when a later extension does not read; a
`compare_paths` fuzz finding, `path-013-bad-ca-critical-policies-then-malformed-bc`),
webpki is not compared with rssig's builder but with the differential's
prediction of it:
rssig's builder with that reading undone (`rssig_path::Prediction`, which
reads a critical policy extension as `UnsupportedCriticalExtension` and is
otherwise rssig's builder). A certificate that carries a unique identifier,
which rssig reads and webpki refuses, is the second such difference
(`UniqueIdentifier`, PATH-045), predicted the same way. A configured root that
carries one must be refused by webpki as predicted, when it is loaded and
before a search, and webpki then searches, and the revocation cross-check runs,
under the root without the field (`rssig_path::webpki_roots`). A signer with
either difference must be refused by webpki
with the predicted text, and has no search. Otherwise the prediction searches
first, every candidate rssig's builder offered getting the verdict rssig's
check gave it and any other passing, and webpki, given the same verdicts,
must offer the same candidates in the same order and end with the same
result, rejections, report and counts; anything else panics as above
(`an_unpredicted_difference_beside_a_predicted_one_panics`). Such a search is
counted as `predicted`, not as accepted or rejected, and as
`predicted_accepted` too when rssig's builder accepted in it; a signer with
one, which has no search, is counted apart (`predicted_signers`). The
limbo and PKITS gates take any of them as a search the differential
compared; as an accepted search, they take such a search only if rssig's
builder accepted in it (`predicted_accepted`), and such a signer, whose
reading is all the differential can compare, only if rssig's builder
accepted its search (`predicted_signers_accepted`). A later predicted
difference (PATH-T037, where it decides
that rssig reads otherwise than webpki) adds its own `PredictedDifference`
variant and its own `Reading` in `rssig_path/cert.rs`, and is predicted the
same way (one that is only in a report is predicted from rssig's report, as below).
One is told by the names of the search rather than by a certificate: PATH-037's
`IssuerNameSpelling`, where the search holds two names the same as OpenSSL
compares names and not the same bytes, which webpki tells apart; its search
is predicted with names compared by their bytes, and the revocation
cross-check predicts that webpki builds no chain for the certificates from the
first spelled otherwise up (`issuer_name_spelling` in its counts). The revocation
cross-check skips an accepted path with such a certificate, which webpki
cannot read.

A signer or candidate with a date before 1970 (PATH-020, `EarlyValidity`) reads
alike in both builders and fails in webpki where the search checks its validity,
so its search is predicted too, and the revocation cross-check skips its path.

**The search's predicted differences (PATH-003, PATH-004, PATH-005, PATH-022,
PATH-023).** A signer that is a CA is one (`CaSigner`). Three
name-constraint rules of rssig's search are not webpki's: a nameConstraints
with neither subtree list or an empty one fails the path, a wildcard dNSName is not excluded by a leading-period
constraint it is not below, and an email name is
compared with an rfc822Name constraint, where webpki fails an rfc822Name and
compares no emailAddress in a subject and no SmtpUTF8Mailbox. They read no
certificate otherwise, so `PredictedDifference::of` does not see them:
`PredictedDifference::of_constraints` asks `rssig_path::constraint_rules`
which rule, if any, each candidate and each configured root meets
over the names under it (`EmptyNameConstraints`, `LeadingPeriodDnsConstraint`,
`EmailNameConstraint`), whether or not the search
reaches it; a leading
period counts only when the signer or a candidate has a wildcard dNSName, and an rfc822Name constraint
only when one has such an email name (`names::holds_email_name`), so a chain
with none, as
most code-signing chains are, is still compared with rssig's builder. A search
with one is compared with the same prediction, whose search takes none of
the three (`Reading::Webpki` in `rssig_path/names.rs`), and counted as
`predicted` alike; the signer reads alike in both, so it has a search
(`a_name_constraint_rule_webpki_lacks_is_compared_with_the_prediction`,
`an_email_name_constraint_webpki_does_not_apply_is_compared_with_the_prediction`).
Three more are asked of the search alone: a directoryName constraint, whatever name
is under it (`DirectoryNameConstraint`), a URI constraint where the signer or a
candidate has a URI (`UriNameConstraint`), and a self-issued candidate where the
search has a name constraint or a path length it could exceed
(`SelfIssuedIssuer`)
(`a_directory_constraint_and_a_self_issued_issuer_are_compared_with_the_prediction`,
`a_uri_constraint_over_a_uri_is_compared_with_the_prediction`).
rssig accepts a path webpki rejects under the last two of the three, a wildcard outside a
leading-period constraint or an rfc822Name within its constraint, and under these three. Where rssig's own rules pass the names
(`a_name_outside_its_constraint_is_not_predicted`), the revocation cross-check then predicts webpki's
own error for those names, `NameConstraintViolation` but for what it cannot read of
an exempt issuer's (`what_webpki_says_of_an_exempt_issuers_names_is_predicted`), for the run that ends at the signer
(`rssig_path::webpki_refuses_names`). Where a name stands twice, so that webpki
would then try another path, whose failure could outrank that error, each
certificate of the run is judged alone (`a_way_around_names_webpki_refuses_hides_no_wrong_choice`,
`an_email_constraint_webpki_finds_a_path_around_is_no_disagreement`).
The name error comes only after it has judged every status of the path
(`a_signer_within_an_email_or_uri_constraint_is_still_judged`). PATH-039's key-identifier rule
(PATH-T032) is predicted the same way: `PredictedDifference::of_key_identifiers`
asks `rssig_path::key_identifier_rules` whether the signer, judged as a
signer, or a candidate that may issue (its basicConstraints says cA, or
does not read), judged as an issuer, is self-issued and has no authorityKeyIdentifier or an empty one
(`MissingAuthorityKeyIdentifier`), or is such a self-issued candidate, or a self-issued signer that is a CA, without a
subjectKeyIdentifier (`MissingSubjectKeyIdentifier`), whether or not the
search reaches it; a configured root is never judged
(`a_key_identifier_rule_webpki_lacks_is_compared_with_the_prediction`).
PATH-044's `UnreadCandidate` is any search with a candidate that does not read:
the prediction counts it at every step, as webpki does
(`a_candidate_that_does_not_read_is_compared_with_the_prediction`).
LIMIT-001's `PathBuildCalls` is told by what rssig's search did, not by what it
was given: it made more than webpki's 200,000 path-build calls, of the 262,144
rssig allows (`differential::counted` takes the number from the search, and
`PredictedDifference::of_build_calls` judges it). Whether rssig's search then
accepted, failed otherwise or stopped at its own limit, webpki must stop as the
prediction does, at 200,000
(`a_search_past_webpkis_path_build_calls_is_compared_with_the_prediction`).

**rssig's own result in a predicted search (PATH-T056).** A predicted
difference is found in what a search is given, whether or not the search meets
it. So rssig's search also records the decision entry of each rule webpki lacks
where the rule takes part (`Did::departures`). Where it recorded none, rssig's
result is held to the prediction's, but for a signer webpki does not read, which
has no search to predict
(`a_search_no_predicted_rule_took_part_in_is_held_to_the_prediction`,
`a_search_held_to_the_prediction_is_held_to_all_of_it`); past webpki's
path-build calls, only up to them, so a search that spends calls webpki does not
need still panics (`a_search_that_need_not_pass_webpkis_path_build_calls_differs`).
Where a rule took part, rssig's result is compared with nothing: unit tests of
the rule hold it. A new rule of the search records its entry where it is taken.

**The report's predicted difference (PATH-026, PATH-T044).** webpki's error
for `required_eku_not_found` holds only the arcs its decoder read, so its
report has no `hex` and reads a purpose with an arc left open, a padding 0x80
octet or an arc past 56 bits otherwise than rssig's, which reports a purpose's
`oid` only when its octets are an OID, exactly. This difference is in the
report, not in a certificate's reading: it is typed as
`PredictedDifference::MalformedExtKeyUsagePurpose` and applied to every
compared report (`PredictedDifference::predicted_report`), which keeps rssig's
`oid` where webpki's decoder reads the octets alike (so webpki's `oid` is
compared with it), replaces it with webpki's reading where it does not, drops
`hex`, takes from webpki's report a purpose that rssig's gives by its length and
SHA-256 (over 64 octets, PATH-026), and rewrites the message; it panics on an `oid` that is not the exact
reading of its `hex`. It is not counted in the search counts. Any other
difference in the report still panics.

No search is skipped, and there is no allowlist.

A difference panics, so the test, the case or the limbo run fails, with a
message that starts `PATH-T028 path differential: webpki differs from rssig's
builder` and names what differs, both sides' values, and the search (the
signer's SHA-256 prefix, the numbers of candidates and roots, the time and
the usage), in this form:

```text
PATH-T028 path differential: webpki differs from rssig's builder: its decisive
failure is <webpki's>, rssig's builder's is <rssig's> (signer sha256:<first 8
octets>.. (<length> octets), <n> candidate(s), <n> root(s), time <seconds>,
usage <OID hex>)
```

`engine/src/trust/differential/tests.rs` plants one difference at a time in a
second builder that is otherwise webpki (another candidate order, an expired
intermediate accepted, another decisive failure, another report message,
rejections in another order, fewer candidates, one more signature
check, another reading of the signer or a root, a root being loaded read
otherwise) and checks that each panics.
`tests/spec.rs` checks that the `tests/cases.json` run compared both accepted
and rejected searches and roots as they were loaded, reading the counts of its own thread
(`path_differential_thread_counts`), and prints them; the x509-limbo report
lists them too, and a limbo run that accepted a case without comparing an
accepted search fails. The `compare_paths`
fuzz target runs the two builders on raw chains ([fuzzing](fuzzing.md)), and
the [NIST PKITS harness](#nist-pkits-harness) runs them on every PKITS path,
as given and through the trust step, and fails on a search it did not
compare.
Counts on 2026-12-08, with rssig's builder authoritative (PATH-T029): the
`tests/cases.json` run compared 927 accepted and 339 rejected searches and
1,141 roots as loaded; the limbo run 3,820 accepted and 5,454 rejected, and
9,812 roots; the PKITS run 285 accepted and 451 rejected; none was skipped,
and the search counts are those of the webpki-authoritative runs of
2026-12-03. With PATH-T039's predicted difference (PATH-027), the same day:
the `tests/cases.json` run compared 937 accepted, 345 rejected and 16
predicted searches, 1 such signer and 1,171 roots as loaded;
the limbo run 3,820, 5,454 and 0, and 9,812 roots; the PKITS run 267
accepted, 310 rejected and 159 predicted searches and no such signer; none was
skipped.

## CRL differential

webpki 0.103.16 reads every CRL rssig's own CRL reader reads (CRL-T093,
`engine/src/trust/rssig_crl.rs`, rules in
[CRL-056](crl.md#crl-056-a-crl-is-usable-only-if-rssigs-crl-reader-admits-it)),
the one production uses, through the engine's test-only `crl-differential`
feature (`engine/src/trust/crl_differential.rs`). Every test build enables
it, as the path differential: the engine's self dev-dependency, the
application's dev-dependency on `rssig-engine`, and the `fuzz/`, `limbo/`
and `pkits/` manifests; each test crate's guard (`common/crosscheck.rs`)
fails the build without it. No product build enables it, and no product
build compiles webpki: it is an optional dependency that only the test-only
features enable (`webpki_is_a_test_only_dependency`,
`no_production_module_names_webpki`).

Each octet string the reader judges, the stand-in copy of a CRL without
nextUpdate included, is read by webpki too (`webpki_crl::verdict`), and the
two readings are compared: admitted or rejected, the `CrlDefect`, and the
report it gives (`details.reason` and message). A difference panics with a
message that starts `CRL-T093 CRL differential: webpki differs from rssig's
reader` and gives both readings and the CRL's octets in hexadecimal, whole,
so it can be replayed. Nothing is skipped and there is no allowlist, the nine
predicted differences below aside; a CRL without
nextUpdate that does not re-encode to its own bytes is not read by either
reader (`Unjudged::NotCanonical`), so there is no reading to compare.

Nine differences are deliberate and typed, predicted differences
(`PredictedDifference`). The first (CRL-T094): a
CRL without nextUpdate whose stand-in copy does not encode is
`NotJudged(StandInDoesNotEncode)`, reported with its own message, where
webpki has no copy to read. For it the differential predicts webpki's
reading of the CRL's own octets: the rejection rssig's reader gives the
same octets without its own rules (`rssig_crl::webpki_reading`), usually `TrailingData(Time)` where
nextUpdate is missing, or an earlier field's defect such as
`SignatureAlgorithmMismatch`. It panics on any other reading by either
side; its panic gives the CRL's length, not its octets (every CRL `read`
hands it is at least 2^28 - 17 octets), and it is not counted. The
command cannot load so large a CRL (LIMIT-006); a unit test reaches it.

The second (CRL-060, `RepeatedExtension`) is a CRL, or an entry, that
repeats an extension, which
rssig's reader rejects as `repeated_extension` and webpki reads past, except
for the issuingDistributionPoint, reasonCode and invalidityDate, whose repeat
it refuses as well. For it the differential predicts webpki's reading as the
reader's own without that rule (`rssig_crl::webpki_reading`), whether webpki
admits the octets or rejects them for a defect the repeat precedes in the
reader's order, and panics when webpki reads them otherwise. It applies only
where rssig's reading is `repeated_extension` and webpki's differs; it is not
counted. The revocation cross-check never meets such a CRL, since it is handed
only CRLs the reader admits.

The third (CRL-067, `MisorderedPointField`) is an issuingDistributionPoint
with a field out of order or repeated, which rssig's reader rejects as
`malformed_extensions` and webpki reads past. It is predicted and checked as
the second is, and applies only where rssig's reading is
`malformed_extensions` and webpki's differs.

The fourth (CRL-056, `IssuerRelativePoint`) is an issuingDistributionPoint
that names its point relative to the CRL's issuer, which rssig's reader reads
and webpki refuses. webpki must reject the CRL's octets as
`issuing_distribution_point`. The rest of the CRL is compared all the same:
webpki reads the same octets with the name's tag made a fullName's
(`rssig_crl::named_in_full`; neither reader looks at the names), and that
reading must be rssig's of the CRL as it is, or one of the other differences;
it is counted as any other. A CRL that names no point has no such form.

The fifth (CRL-071, `EarlyDate`) is a CRL with a date before 1970, which
rssig's reader reads and webpki refuses. webpki must refuse the CRL's octets for
the date, and must read them with a stand-in for each such date
(`early_time::crl_from_1970`) as rssig reads the CRL, or as one of the
other differences. `a_date_before_1970_is_a_predicted_difference` plants each
other reading.

The sixth (CRL-071, `UtcInvalidityDate`) is an entry whose invalidityDate is a
UTCTime, which rssig's reader rejects as `bad_der_time` and webpki reads. It is
predicted and checked as the second is.

The seventh (CRL-076, `LongValue`) is a CRL with a value longer than webpki takes,
which rssig's reader reads. webpki must refuse the CRL as the reader does with
webpki's bound (`a_long_value_is_a_predicted_difference`). webpki has no reading
of the rest of it, so there rssig's is held by the unit tests alone
(`a_value_of_a_crl_may_be_of_any_length`). The fourth, fifth, eighth and ninth
are looked for first, and the CRL made from any is compared as this one if its value is long; a
relative point that webpki stops before, at a long value, is this one alone.

The eighth (CRL-006, `RoleWithoutPoint`) is an issuingDistributionPoint that
names no point and has a role flag that is TRUE, which rssig's reader reads and
webpki refuses. It is checked as the fourth is, on the same octets with the
extension's OID made authorityKeyIdentifier's (`rssig_crl::without_role`;
neither reader looks into that one). rssig admitting a CRL with neither a point
nor a role panics.

The ninth (CRL-077, `WithoutExtensions`) is a v1 CRL or one without extensions,
which rssig's reader reads. webpki must refuse the CRL as the reader does without
that rule, and must read the same CRL made v2, with an extension neither processes
(`rssig_crl::completed`), as rssig reads the CRL, or as one of the other
differences (`a_crl_without_extensions_is_a_predicted_difference`). A v1 CRL that
rssig refuses for its extensions has no such reading. It is looked for after the
fourth, fifth and eighth, and before the others.

`engine/src/trust/crl_differential/tests.rs` plants a difference in the
reading, the defect, the name and between a reading and none, and in the
first predicted difference (another unjudged cause, another name, an
admission, a prediction of admission) and in the second (a webpki reading the
rule-free reading does not give), in the third likewise, and in the fourth
(an admission by webpki, rssig refusing the name or reading the rest of the CRL
otherwise), and checks that each panics; in the second, third, fourth and sixth, also
that `compare` itself panics when webpki reads the CRL otherwise.

`tests/spec.rs` checks that the `tests/cases.json` run compared both
admitted and rejected readings on its own thread
(`crl_differential_thread_counts`) and prints them; the x509-limbo and PKITS
reports list them, and a run with CRLs that compared none fails. The
`compare_crls` fuzz target runs both readers on raw octets
([fuzzing](fuzzing.md)), seeded from every committed CRL.
Counts on 2026-12-08: the `tests/cases.json` run compared 1,423
admitted and 32 rejected readings; the limbo run, over its 22
cases with CRLs, 21 and 2; the PKITS run 566 and 50; with no difference.

## Coverage reports

Install the optional development tool and matching LLVM tools. For Homebrew Rust:

```sh
brew install cargo-llvm-cov llvm
```

For a rustup-managed toolchain:

```sh
rustup component add llvm-tools-preview
cargo install cargo-llvm-cov --version 0.9.1 --locked
```

Run the same Cargo tests, including the Serde-loaded JSON specification, with
instrumentation and render both formats:

```sh
make coverage
```

This invokes cargo-llvm-cov, not an external test runner. It also saves per-case
JSON results to `target/coverage/conformance.json`; ordinary `cargo test` does not
write that report. To run only the JSON specification through the CLI library:

```sh
cargo test --locked --test spec cli_conforms_to_committed_json_specification -- --exact
```

Open `target/coverage/html/index.html` directly in a browser. Cobertura consumers
can read `target/coverage/cobertura.xml`. Both reports use the same recorded run;
rendering a second format does not rerun tests. No coverage service or token is
required. Coverage and test tooling are not runtime dependencies.

With Homebrew Rust, `make coverage` automatically locates the installed Homebrew
LLVM tools. Explicit `LLVM_COV` and `LLVM_PROFDATA` overrides are preserved.
Their LLVM major version must be compatible with `rustc -vV`. With rustup,
matching tools come from the `llvm-tools-preview` component.

Reports exclude integration-test files and fixture builders under `engine/src/tests.rs`
and `engine/src/tests/`. Production source remains included, including the thin binary
adapter even though fixture and specification tests invoke the CLI library directly. A coverage
percentage is an execution measure, not a claim that every possible invalid
input or Windows policy has been tested.

## CI

GitHub Actions runs the passes of `make lint` in two Ubuntu lint jobs side by
side (BUILD-T052), each pass a step of its own: `lint-sets` those over the
release profile, the reduced feature sets and the documentation, and `lint`
every other. The documentation of the reduced sets needs the dependencies their
Clippy runs compile, so those stay in one job. Any other pass may move between
the two to balance them; a
[repository check](#repository-checks) fails when the two do not run each
command of `make lint` once between them. It runs
`cargo test --locked` in separate verification jobs on Linux and macOS, and
each of those then checks the release program with its stdout closed, as no
other job builds it (BUILD-T029;
`the_verify_job_runs_the_release_program_with_stdout_closed`). The
macOS job runs daily (04:17 UTC, or hours later when GitHub is busy) and when
the workflow is started by hand, as before a release
([checklist](release.md#release-checklist)), not on a push or a pull request:
GitHub cancels the job when no macOS runner takes it, which fails the run. A
macOS job cancelled with no steps never got a runner and tested nothing: run it
again. One cancelled after 20 minutes timed out: read its log.
In every run the `lint` job runs Clippy for `aarch64-apple-darwin` on both
packages and their tests from Linux, which type-checks the macOS build without
linking or running it. On main a newer push never cancels a run in progress,
but it replaces a push's run that still waits for one, so not every commit on
main has a finished run; no push replaces the daily run or one started by hand.
GitHub requires no check before a merge: main has no branch protection, and
`gh api repos/<owner>/<name>/rules/branches/main` answers `[]` (2026-12-24).
The commands of the [feature-boundary checks](#running-tests) run in two jobs
side by side (BUILD-T051): `verification-features` tests the engine with
`verify` and with `retrieval`, and `library-features`
runs every other one. A command may move between the two to balance them; a
[repository check](#repository-checks) fails when the two do not run each
command once between them.
An `msrv` job builds both packages, their tests and the engine without std on
the [MSRV](release.md#supported-toolchain), and runs no test (BUILD-T008).
A `package` job runs `make package-check` (see [Packaged crates](#packaged-crates)).
A separate Linux coverage job runs `make coverage` and uploads
the `coverage` artifact. Download and extract it,
then open `html/index.html`; `cobertura.xml` is alongside the HTML directory.
The job posts no pull request comment and no check beyond its own job status,
and enforces no coverage threshold; it runs with the workflow's read-only
token.

The `Verdict report` workflow (`.github/workflows/verdict.yml`, DOC-T040)
runs `make verdict-report` for the head of every pull request against the
pull request's base branch. It checks out the head itself with its history,
not GitHub's merge of it with the base, so the report names the head. It fails when the report cannot be made, never for
a move the report lists, and it has no run on main.

Every job of these two workflows starts from [the build
cache](#the-build-cache), when there is one for its inputs.

The ordinary test jobs require no coverage tool. No job regenerates fixtures or
needs Java, Go, external signing tools, system trust contents, or network CRLs.
Two separate workflows, `x509-limbo` and `NIST PKITS`, run the
[x509-limbo harness](#x509-limbo-harness) and the
[NIST PKITS harness](#nist-pkits-harness) on the pull requests that touch the
engine or the harness, weekly and by manual dispatch; they are the only jobs
that download test data. `make lint` runs the unit tests of both.

### The build cache

A job of `ci.yml` restores the dependencies that an earlier run on main compiled
for the same job (BUILD-T052; owner, 2026-12-24: "Split Lint, add cache", saved
only from main). Two actions of the repository
do it, `.github/actions/restore-build` and `.github/actions/save-build`, through
GitHub's own cache action, and `scripts/build-cache.sh` names a cache and says
what it holds. No session runs any of them. Repository checks hold each rule
below ([build cache](#repository-checks)).

- **Only a push to main saves one**, after the job has passed, so no pull request
  can change what another run restores. The verdict report runs for pull requests
  alone: it restores the cache of `verify`, whose packages and features it
  builds, and copies it to its two sides.
- **A cache is used for the inputs it was made from, or not at all.** Its name
  holds the job and a digest of the runner's image, `rustc -vV` and the Cargo
  version, the variables that set compiler flags or a profile, every
  `Cargo.toml` and `Cargo.lock`, Cargo's configuration and toolchain file, and
  what says which commands a job runs (`ci.yml`, the two actions, the Makefile
  and the scripts it builds with). With those last a change to a job's commands also
  saves what the new commands compile, at the price of a miss after each. There is
  no fallback to a cache of another
  name. A script or a file that comes to decide what a job compiles is added to
  the list in `scripts/build-cache.sh`.
- **It holds nothing built from the repository's own code**: Cargo's registry
  index and downloads (not the sources, which it extracts again), and in each
  build folder what was compiled of the packages a registry supplies. The rest is
  removed before a save and once more after a restore, so each job compiles and
  tests its own checkout. Cargo would not promise that by itself: it takes a source
  file for unchanged when the file is older than what was built from it
  ([measured](#what-a-restored-build-hides)).
- **A miss is no failure.** Without a cache, or when a cache step fails, the job
  compiles everything: a restore that broke off is removed first. The first run
  on main after an input changes is such a run and saves the new cache; so is a
  pull request that changes an input, which saves none. `scripts/build-cache.sh`
  knows where Cargo builds as of 1.100; were a later Cargo to build elsewhere,
  it would leave nothing to save, and a repository check fails in CI. The
  Cargo of the `msrv` job is older and builds elsewhere too, so its cache holds
  the downloads alone.
- **The fuzz corpus is used right before each save.** GitHub keeps 10 GB of
  caches for a repository, the corpus of `fuzz.yml` among them, and what fuzzing
  added to it is lost with it. "Once a repository has reached its maximum cache
  storage, the cache eviction policy will create space by deleting the caches in
  order of last access date, from oldest to most recent"
  ([source of GitHub's documentation](https://github.com/github/docs/blob/main/data/reusables/actions/cache-eviction-policy.md),
  read 2026-12-24), and "If you exceed the limit, GitHub will save the new cache but
  will begin evicting caches until the total size is less than the repository limit"
  ([the same](https://github.com/github/docs/blob/main/data/reusables/actions/cache-eviction-process.md),
  its variable for the name filled in). So a save restores the corpus first, and the
  build caches used longer ago go before it. The restore is a whole one: GitHub does
  not say that `lookup-only` counts as an access. A step that fails stops the save,
  but the cache action only warns of a failed download, and then the save goes on.
  That the corpus survives is reasoned, not observed
  ([BUILD-T057](tasks/build-t057.md)). A `limbo.yml` or `pkits.yml` run that does not
  find its own corpus downloads it again.

The log of a job's step "Restore the build cache" gives the cache's name, each
input, and on a hit its size and time; the step "Save the build cache" of a run
on main gives the size of each build folder and the cache's compressed size.
GitHub also removes a cache not used for a week ([README](https://github.com/actions/cache/blob/0057852bfaa89a56745cba8c7296529d2fc39830/README.md#cache-limits)
of the action, "Cache Limits").

#### What a restored build hides

`cargo test --locked --no-run` with Cargo 1.100.1, 2026-12-24, on build folders
restored into a fresh checkout at the same path: "whole" as the build left them,
"stripped" as `scripts/build-cache.sh strip` does. "Old" files are dated before the
build, "new" ones after it, as in CI. "Broken" adds `compile_error!("changed");` to
`src/lib.rs`.

| Copy | The checkout's files | Compiled again | Result |
| --- | --- | --- | --- |
| whole, 650 MB compressed | new, unchanged | `rssig`, `rssig-engine` | passes |
| whole | old, unchanged | nothing | passes |
| whole | old, broken | nothing | **passes**: the error is not seen |
| stripped, 148 MB compressed | old, broken | `rssig`, `rssig-engine` | fails with `error: changed` |

So keeping our own output would save nothing in CI, where files are new, and a
check would be true only by the clock.

#### Job times without a cache

Seconds without the wait for a runner (`gh api
repos/<owner>/<name>/actions/runs/<run>/jobs`): before BUILD-T052, runs 51496303711
and, for the verdict report, 51496303688; with it, 51503520380 and 51503520367, then
51509190918 and 51509190947. None had a cache; the time with one is not measured
([BUILD-T057](tasks/build-t057.md)).

| Job | Before | With it | With it |
| --- | --- | --- | --- |
| Lint | 426 | 318 | 267 |
| Lint feature sets and documentation | none | 348 | 267 |
| Library features and no_std | 531 | 475 | 586 |
| Verification and retrieval features | 297 | 282 | 247 |
| Verify (ubuntu-latest) | 347 | 348 | 238 |
| Coverage (Cobertura and HTML) | 291 | 254 | 381 |
| Packaged crates | 74 | 98 | 97 |
| Verdict report | 337 | 294 | 325 |
| all jobs together | 2,303 | 2,417 | 2,408 |
| from the push to the end of the last job, waits included | 539 | 482 | 640 |

Library features and no_std ended last in each of the three.

## Fixtures

Commit binary fixtures and their provenance, SHA-256 digests, and intended
outcomes in `tests/fixtures/manifest.json`. Ordinary tests consume committed
fixtures; they must never regenerate expected data or overwrite fixtures.
Generated fixtures use public, deterministic **test-only** keys and a fixed
validation time. Synthetic fixtures are PE/CFB/CAB containers and inert comment-only scripts; externally signed artifacts have per-artifact provenance.
Do not put real private keys or proprietary binaries in the repository.

The explicit maintenance command is:

```sh
cargo test --locked regenerate_cli_fixtures -- --ignored
```

It runs every fixture generator in `CLI_GENERATORS` (`engine/src/tests.rs`)
in order. Each one builds its files in memory and reads, through `Generated`,
only its own files, the files of the generators before it, or a committed
fixture no generator builds; a read of another file through `Generated` fails, though a
direct disk read is not yet caught (TEST-T027). It writes nothing if two
generators build one name, which on disk would leave only the later file.
Each listed generator has exactly one other ignored `regenerate_*` test,
which writes that generator's files after building those of the generators
before it, and writes nothing if an earlier file it reads differs from the
committed one; `every_maintenance_run_names_one_listed_generator` checks this. Run one maintenance test
per command: run together, one could read a file another is rewriting.

After intentional regeneration, review all binary changes and update the
manifest. Add independent jsign/relic-produced or publicly redistributable
fixtures with source/version/license information when extending interoperability.
The existing synthetic corpus alone is not evidence of full interoperability.

Windows-oracle integration is deferred. The current development loop runs the
committed fixtures and JSON expectations locally; it requires no Windows
environment or external verifier. Passing these expectations must not be
described as Windows compatibility validation.

## Portable CLI specification

`tests/cases.json`, `tests/cases.schema.json`, `tests/output.schema.json`, `tests/fixtures/manifest.json`, and
the committed fixture files define the CLI conformance specification. Keep these
files even if every Rust source file is deleted: a clean-room implementation in
any language can use the same argv, artifacts, exit codes, and JSON assertions.
The Rust runner is an adapter for this implementation, not the specification.

The schema and the runner are held together in `tests/common/case_schema.rs`,
since an implementation that reads the one must refuse what the other does:

| Held | Test |
| --- | --- |
| `cases.json` meets its schema, and the schema its draft | `the_committed_cases_conform_to_their_schema` |
| both refuse the same broken suites, but for the rules `RUNNER_ONLY` lists, which no schema can state | `the_schema_and_the_runner_refuse_the_same_suites` |
| a new property of the schema is among those tried | `the_seeds_hold_every_property_of_the_schema` |
| no object of a JSON file of the specification gives a key twice, which the schema never sees, and the runner not in a map, `json` or a scripted answer | `no_object_of_a_specification_file_repeats_a_key` |

A case's `json` is part of the output; `tests/output.schema.json` states the
whole of it, with what is always written and most rules on when another member
is, and refuses no member or name it
does not know, but a third command ([reading conventions](compatibility.md#reading-conventions)), but any
`null` of a member it lists:

| Held | Test |
| --- | --- |
| each case's output meets it, and has no `details` member it does not list | `cli_conforms_to_committed_json_specification` |
| it has every member and name of the report types, with type and presence | `the_output_schema_has_every_member_and_name_of_the_report_types` |
| it lists the `details` members the code gives `detail` by name, reached by a case or not | `the_output_schema_lists_every_details_member_the_code_names` |
| it refuses a `null` and a missing member, not an added one | `a_broken_document_is_refused_and_a_longer_one_is_not` |
| it refuses a member where another says it is not written | `a_document_that_contradicts_itself_is_refused` |

What a case refers to is held elsewhere: its decision by `Suite::validate`, its
files by [the manifest check](#manifest-consistency).

Suite version 1 uses:

- `id`: unique case identity, independent of Rust test names.
- `command`: argv after the program name; never a shell command.
- `input`: optional fixture filename, appended as one argument.
- `inputs`: optional ordered array of fixture filenames; mutually exclusive
  with `input`. Omit both for help/version/argument-only cases.
- `expect.exit_code`: exact expected exit code.
- `expect.json`: recursive object subsets, exact array lengths/order, and exact
  scalar values/types for verification results on stdout. Whatever a case
  expects, the runner fails it when its JSON output holds a `null` anywhere,
  values inside an error's `details` and array elements included (TEST-T039): an
  absent value is left out ([absent versus
  null](compatibility.md#absent-versus-null)), so a `json` expectation never
  holds one.
- `expect.contains`: string fragments at RFC 6901 JSON Pointers in the output;
  nonempty, and only with `json`.
- `expect.stdout` / `expect.stderr`: exact stream contents, including an empty
  string to assert that nothing was emitted.
- `expect.stdout_contains` / `expect.stderr_contains`: nonempty arrays of plain
  text fragments. Exactly one of `json`, `stdout_contains`, or `stderr_contains`
  selects the output mode. Text cases reject JSON output; JSON cases require
  exactly one JSON document. Stderr must be empty unless explicitly expected.
- `expect.json_absent`: optional with `json` (a JSON-mode case); a nonempty
  array of RFC 6901 JSON Pointers to members that must **not** be in the
  output, since `json` checks a subset and cannot say that a field is missing
  (a forged CRL is reported with `unusable_crl`, a set-aside one without it).
  - Each pointer names a member of an object, never an array element; it has no
    empty token and uses only the escapes `~0` and `~1`; none repeats.
  - The pointer's parent must exist in the output and be an object, so a
    mistyped pointer fails instead of passing. A member whose value is `null`
    is present.
  - A pointer may not name a member that `json` expects, nor a member of
    something `json` shows is not an object. This validation is best effort: a
    mistyped ancestor that `json` does not mention fails when the case runs.
- `expect.stderr_once`: optional with `stderr_contains`; nonempty array of plain
  text fragments that must each occur exactly once in stderr, so a diagnostic
  states each cause once.

Whatever a case expects, the runner also holds its JSON output to three
checks of `tests/spec.rs`:

- No `null` anywhere (`check_no_null`, above).
- Every error object, one with a `code` or a `message`, a per-file error or a
  `crl_retrieval.failures` entry, has a `detail` equal to its `message`
  (`check_detail_is_message`, [problems.md](problems.md)). A command
  document's own `type`, `title` and `detail` carry no `code` and are no
  error object. Neither is an entry of a `warnings` list: its `code` is of
  the warnings' vocabulary, it says what qualifies an answer, and it has no
  prose.
- Every accepted result of a `verify` command without `--include` is within
  the answer's size bound (`check_answer_size`,
  [LIMIT-007](limit.md#limit-007-a-result-is-kept-only-within-the-report-limits)):
  as compact JSON, at most 1 KiB, plus 1 KiB for each entry of `signatures`,
  plus 8 KiB for each certificate the result names (a signature's `signer`,
  each element of its `path`, and the same of its `timestamp`). Outside the
  bound are `file`, `file_hex` and `ok`; `rdp`, `appx`, `crl_retrieval` and a
  signature's `digests.page_hashes`, which grow with the file or the
  retrieval; and the `error` of a signature that failed.
  `specification_an_answer_over_its_size_bound_fails` holds that a result
  over the bound fails its case.

`every_kind_trusted_verification_accepts_is_accepted_without_revocation`
(POLICY-008) reads the mode from the expected `policy`: a case pins an
acceptance without revocation (`pins_an_acceptance_without_revocation`) when
it is a `verify` command with `--no-revocation` and exit code 0 whose
expected JSON gives every result `ok: true`, a `policy` whose `trust` is
`roots` and whose `revocation` is `none`, and at least one signature, each
`verified: true`; for an MSIX/AppX bundle, also at least one member, and the
same `policy` and signatures of every member's `verification`. Every kind of
input a case accepts with revocation needs such a case.

Inputs are relative to the suite's fixtures directory. Root/CRL argument paths
are relative to the suite file, as are explicit `fixtures/...` argv paths. The
Rust adapter resolves them without changing global cwd. Each
verification invocation returns exactly one JSON document on stdout. Command
errors are plain text on stderr; help/version are plain text on stdout. Keep validation times, explicit
roots, and local CRLs pinned so expected results are portable and offline.

A result names its file by the path the command was given, so a case that a
report limit decides (LIMIT-007) would depend on where the checkout is:
`cli_conforms_to_committed_json_specification` gives each path from the
package's root, and fails when one names the checkout.

The manifest pins the bytes, SHA-256, provenance, and intended outcomes of the
fixtures. `cases` links identify declarative cases; optional `tests` links point
to additional native regressions. Neither fixture generation nor expected-output
regeneration is part of ordinary tests or coverage, with one exception that
writes nothing: `committed_fixtures_match_their_generators` (`engine/src/tests.rs`)
runs every generator in `CLI_GENERATORS` in memory and requires, for each, that
the files it generates are exactly those the manifest attributes to its one
maintenance test (`engine/<source path>::regenerate_<name>`, in an
artifact's `generator` or its provenance's) and that each committed file holds
the generated bytes (`assert_committed_files_match` in
`engine/src/tests/generated_fixtures.rs`). It also requires every manifest
fixture with a prefix a generator owns (`OWNED_PREFIXES`: `tsa-`, `time-`,
`policy-`, `alg-rsa-`, `path-`, `good-path-`, `bad-path-` and `crl-path-`, and
`fuzz-tsa-name-`, whose generator, `tsa_name_seeds::write`, runs last and
verifies every other fixture for the `match_tsa_name` fuzz seeds) to be that
generator's. Every manifest fixture no generator builds is listed, as signed
outside the repository (`SIGNED_OUTSIDE`) or made by hand (`HAND_DERIVED`);
which of the two a fixture belongs in is not yet checked (TEST-T029). So no
generated file, `crl-` or other, escapes the comparison by
being attributed to no generator or to one that does not build it. The
generators are built once per test run (`cli_generator_files`) and shared with
`cli_generators_build_distinct_files`, the path generator once more in each of
its two key tests to record its keys (`generated_keys`). Building them takes
about 6 s in a debug `cargo test`, as it did before in
`cli_generators_build_distinct_files`; the comparison adds under a second.
The modules under `engine/src/tests/` find committed
fixtures through `fixtures_dir()`: no line of theirs names `CARGO_MANIFEST_DIR`
or `tests/fixtures` unless it starts with `//` or holds an `include_bytes!(`
(`test_modules_find_fixtures_through_fixtures_dir`; TEST-T030 tracks the test
modules beside the code).
These generators are deterministic (fixed keys, RFC 6979 ECDSA), so a change to
one fails the comparison until the fixtures are regenerated and reviewed.
`the_manifest_states_exactly_the_keys_the_path_generator_uses` records the keys
`regenerate_path_fixtures` builds and requires the `keys` provenance of each
artifact attributed to it, found as the comparison above finds them, to list
exactly those, so a key added or dropped fails until the manifest, and the
list the test pins, say so. The text is `keys_provenance`'s, word for word, and
the failure prints it. The
list is the generator's whole set, not each file's, since the generator reuses
its keys across files. `every_path_certificate_and_crl_uses_recorded_keys`
keeps every key it uses recorded: each certificate it writes holds a recorded
key, each certificate and CRL is signed by one, each signed file's one
signature verifies under such a certificate with no unsigned attribute or CRL
beside it, and every recorded key is found this way. Of the other generators, only the RDP
EKU-retry fixtures' manifest entries name a key constant, unchecked
(TEST-T023).

### Manifest consistency

`tests/manifest.rs` checks the manifest against the committed fixtures, the case
specification, and the tests and generators it names. It runs in
`cargo test --locked` and never regenerates or modifies a fixture. Rust sources
under each package's `src/` and `tests/` (`src/`, `tests/`, `engine/src/`,
`engine/tests/`; never `tests/fixtures/`) are parsed with `syn`, so comments and string literals never count as code; a
file `syn` cannot parse or that is not UTF-8 is recorded and reported by
`committed_sources_index_without_errors` rather than silently ignored or
panicking. One
test of the directory scan creates and removes a scratch directory under
Cargo's `CARGO_TARGET_TMPDIR`, named per process so concurrent runs cannot collide.

| Rule | Requirement |
| --- | --- |
| Schema | Only known fields with the expected types; `schema_version` is 1. A misspelled field fails instead of being ignored. |
| Paths | `file` is one plain name directly in `tests/fixtures/`: it starts with an ASCII letter or digit and contains only those, `.`, `_`, and `-`, and is not `manifest.json` in any letter case. It is listed once, compared case-insensitively because macOS checkouts are case-insensitive. |
| Presence | Every listed file exists; every file in the directory is listed; the directory has no subdirectories. By-product files matching `.gitignore` (`.DS_Store`, `._name`, `.name.swp`, `name~`) are skipped: no artifact can have such a name. Any other hidden file, and every directory, is reported. |
| Content | `bytes` equals the file length and `sha256` is the lowercase hexadecimal digest. |
| Description | Nonblank. |
| Provenance | The manifest-level default is complete. An artifact with a `provenance` object records a `license` and a `source`, `generator`, or `command`. An artifact produced outside the repository (a `signer`, `signer_jar_sha256`, `upstream_revision`, or URL `source`) states its own `license`, and so does anything derived, through any chain of `source` links, from such an artifact or one with a `provenance` object. A URL is any `scheme://` text, in both the manifest and case arguments. No recorded provenance or license value is blank. |
| Generators | Each `generator` names a Rust source file under a package's `src/` or `tests/` (or `build.rs`), by repository-relative path such as `engine/src/tests.rs`, optionally followed by `::function` naming a free function declared in it (`inner::function` inside an inline `mod inner`), then optionally whitespace and a note. Methods and anything inside a block (function bodies, closures, const initializers) cannot be named. |
| Case links | Each ID in `cases` is defined in `tests/cases.json` (`UnknownCase`) and listed once (`DuplicateCase`). |
| Case inputs | Every file a case reads is a listed artifact. `tests/common/spec_suite.rs` defines the case types and `Case::files_read`, shared with `tests/spec.rs`: `input`, `inputs`, CRL response bodies, `fixtures/...` arguments, `--roots`/`--crl` values in both forms, and plain arguments containing a path separator. It destructures every case and expectation field, so a new field does not compile until it is classified. As in Clap, a value starting with `-` directly after a path option is another flag (the option's value is missing), except a lone `-`. Arguments after `--` are positional files read relative to the CLI's working directory, so they always fail; in `--flag=value`, only the value is checked for a path or URL. CRL response bodies must be listed plain names, never intentionally absent ones, since the runner reads them whenever the CLI requests their URL. A path option without the `fixtures/` prefix (even a listed name), a path leaving the fixture directory, a trailing separator or `.` segment, or an exempt file such as `manifest.json` fails. A bare positional argument without a separator is not treated as a file: the existing ones only appear in argument-error cases the CLI rejects before reading anything. |
| Path options | `PATH_OPTIONS` equals every long name, alias, and short form of the options whose value Clap parses as a `PathBuf`, read from the real parser by the unit test `path_options_match_the_cli_definition` in `src/cli.rs`, which `include!`s the list from `src/cli/path_options.rs` (shared with `tests/common/spec_suite.rs`) so the parser stays private. Subcommands are walked at every depth. A new file-valued option, alias, or short form fails until the runner and this check know about it. |
| Fixture directory | `cases.json` names `fixtures`, the directory this manifest describes. Otherwise that single problem is reported and case inputs are not checked. |
| Case IDs | Case IDs in `cases.json` are unique; the runner's own validation also rejects duplicates. Case `input`/`inputs` and CRL response bodies are plain fixture names in the schema (`$defs/fixtureName`), the runner, and this check (`spec_suite::is_fixture_name`). |
| Test links | Each `tests` entry is `module::function`: a top-level function marked `#[test]` in `tests/cli/<module>.rs`, a module that a test target under `tests/` includes. |
| Pairs | `paired_good` names another listed artifact. |
| Derived sources | A top-level `source` that is not a URL (`scheme://...`) names another listed artifact. A `source` inside a `provenance` object is free text and is not resolved. |

Intentional exceptions are constants in that file:

- `manifest.json` is the only unlisted file. Diagnostic JSON and helper data
  such as `cli-missing-files.json` are ordinary listed artifacts.
- `missing.exe`, `missing-root.der`, `missing.crl`, and
  `missing-parse-input.exe` are inputs that cases name because they do not
  exist. Each must stay absent (`PresentAbsentInput`) and remain used by a case
  (`UnusedException`).

Artifacts without provenance of their own inherit the manifest-level default
(repository-generated, Apache-2.0). Two relationships are deliberately not
enforced: an artifact may list a case that reaches it only indirectly (for
example an issuer certificate embedded in the signed input), and an artifact
need not list every case that reads it. Each rule has a test that breaks a copy
of the committed data and requires exactly the expected problems, and no
others. An entry with an unsafe or duplicate name still has its other fields
checked, so one run reports all of its problems.

## Repository checks

`tests/repository.rs` checks committed files that no product code reads, so a
malformed one fails `cargo test --locked` instead of passing unnoticed, and a
source convention the compiler cannot check. YAML is
parsed with [`yaml-rust2`](https://crates.io/crates/yaml-rust2), a pure-Rust
YAML 1.2 parser and a dev-dependency of the root package only, never matched
with a pattern.

| Check | Requirement |
| --- | --- |
| Project skills | Every entry of `.claude/skills/` is a directory holding a `SKILL.md` whose first line is `---` and whose frontmatter, up to the next `---` line, is one valid YAML document (no duplicate keys): a mapping with a string `name` equal to the directory's name and a nonblank string `description`. The `name` and `description` also meet the [documented skill limits](#skill-field-limits): a `name` of at most 64 characters, made only of `a`-`z`, `0`-`9` and `-`, and containing neither `anthropic` nor `claude`; a `description` of at most 1,024 characters. Both are counted in characters (Unicode scalar values) of the parsed YAML value, so a folded description is counted after folding; a skill that passes has a directory name that meets the same `name` requirements, since the two must be equal; and an empty or whitespace-only quoted `name` is blank, as a `description` is. The closing line may end the file and a CRLF line ending (a Windows checkout) is read as LF; a byte order mark is no `---` line, and a delimiter with trailing whitespace or a stray `\r` is reported as such. By-product regular files are skipped by the same rule as in [Manifest consistency](#manifest-consistency) (`tests/common/by_product.rs`: `.DS_Store`, `._name`, `.name.swp`, `name~`); a directory is always checked. `SKILL.md` is found by its exact name, even on a case-insensitive file system. A symbolic link, as `.claude`, `.claude/skills`, an entry or `SKILL.md`, is never followed and is reported as one, and so is a name that is not UTF-8. Every skill AGENTS.md names, as a backticked word (or a list of them joined by `,`, `and` or `or`) followed by the word `skill` or `skills` in any case, or as `/name` with any arguments, must be among those checked, and so must the five it names today; a code fence, double or escaped backtick, or unbalanced backtick in AGENTS.md fails the check. |
| Report compatibility | `tests/repository/compatibility.rs` parses `engine/src/domain.rs` with `syn` (its top-level items: structs of any visibility and public enums, not the unit tests' module) and checks three conventions of [compatibility.md](compatibility.md); the two `Domain` checks fail on an item that would hide report types or an `Option` from the scan or that serde writes otherwise than its derive says (`Domain::unread` lists the kinds: an inline module other than the `#[cfg(test)]` one, a type alias, a renaming or glob `use`, a field naming a type that is neither declared in `domain.rs`, a generic parameter nor one of a short `KNOWN` list (so an `Option` alias from another module is not missed), a hand-written `Serialize`, `serde(transparent)` and others), only types that derive `Serialize` (directly or in a `cfg_attr`) are read, a hand-written `Serialize` at any depth of any engine source counts, as does an item macro there whose tokens name `Serialize`, the null check fails on a field listed twice, and serde's list forms (`rename(serialize = ..)`) are read, not rejected. `every_report_vocabulary_enum_is_non_exhaustive_and_listed`: every public enum whose variants are all units carries a bare `#[non_exhaustive]`, the set of such enums equals the first column of the document's "Vocabularies" table, and every public enum with a data variant is `#[serde(untagged)]`. `every_null_report_field_is_listed_with_an_open_task`: the `Option` fields of structs of any visibility, private fields included, that serde writes as `null` (no `skip_serializing_if = "Option::is_none"`, `flatten`, `skip` or `skip_serializing`; another predicate still writes `null`) equal the first column of the "Serialized as null today" table, and each row's task is an unchecked entry in `TODO.md`. `every_public_report_struct_is_non_exhaustive`: every public struct of `domain.rs`, of any kind, carries a bare `#[non_exhaustive]` (a `cfg_attr` form is reported), so a new top-level struct is caught with no list to update; a struct it cannot see (in an inline module or an item macro) fails the two `Domain` checks through `Domain::unread`. Attributes are read as attributes, so a comment naming one is not one; five tests feed sample sources and documents and require each disagreement, unreadable item and malformed row to be reported, and one requires a hand-written `Serialize` to be found at any depth. |
| Release support | `tests/repository/release.rs` runs the Cargo that runs the tests (the `CARGO` variable, or `cargo` on `PATH` without it; never the `rssig` binary). `no_product_build_compiles_pem_rfc7468` (BUILD-T031) reads `cargo tree --locked --workspace --all-features --target all --edges normal,build` and requires no pem-rfc7468 in it, since product code reads PEM with its own reader (TRUST-009); so that a check that read too little does not pass, it requires that tree to hold `schannel` (a Windows dependency, listed only when every target is read) and the same tree with `dev` edges to hold pem-rfc7468. `no_locked_dependency_requires_a_newer_rust_than_the_declared_msrv` reads `cargo metadata --locked --all-features --filter-platform <host> --filter-platform thumbv7em-none-eabi` and requires both workspace members to declare the root package's `rust-version` (the [MSRV](release.md#supported-toolchain); both inherit it from the workspace, which the check does not itself read) and no locked dependency of the host or `thumbv7em-none-eabi`, with every feature of both packages and every dev-dependency, to declare a newer one (other targets' own dependencies and `fuzz/Cargo.lock`, which needs nightly, are outside it); it fails if no dependency declares one, so a misread graph does not pass. Each Cargo command runs `--offline` first and online only if that fails (a failure reports both errors), so a run without network passes once Cargo's cache holds every manifest; on a cold cache Cargo downloads those of dependencies the build left out, other platforms' included for the `cargo tree` check. `packaged_crates_ship_only_sources_and_licence_files` runs `cargo package --list --locked --allow-dirty` for each package and allows only Rust sources under `src/` outside a `tests.rs` file or `tests/` directory at any depth or a by-product there (a path segment starting with `.` or ending in `~`), as both `include` lists exclude them (they take only `src/**/*.rs`), `LICENSE`, `NOTICE`, the application's `README.md`, and Cargo's `Cargo.toml`, `Cargo.toml.orig`, `Cargo.lock` and `.cargo_vcs_info.json`; it fails if `src/lib.rs` is missing. `every_engine_feature_has_a_packaged_build` reads the engine's features with `cargo metadata --locked --no-deps` and requires each to be in a host set of `scripts/package-features.txt` or `covered` there, every name there to be an engine feature, no set listed twice in any order, and every set of CI's two library jobs kept, host and `thumbv7em-none-eabi` (BUILD-T010). `the_package_check_script_builds_each_set_with_cargos_toolchain` (Unix) runs `scripts/package-check.sh` with stand-ins for Cargo and rustc that log their arguments, from a directory other than the root by its absolute path and from the root by its relative path with a `CDPATH` set, and requires every set's build from the root with the flags passed through and logged as run, a failing build to fail the script with no build after it, a signal to end it with that signal's status and its temporary directory removed (a signal ignored when the tests started, as under `nohup`, cannot be delivered and its case is skipped with a message), relative paths in `CARGO` and `RUSTC` to be the caller's, a `CARGO` path with blanks, a multi-word `CARGO` (split on blanks, tabs included), the rustc of Cargo's toolchain asked with its `+toolchain` as `RUSTUP_TOOLCHAIN`, and the no_std builds skipped with a message where it lacks the target. `the_package_check_runs_cargo_with_a_private_cargo_home` (Unix) runs the script with stand-ins and requires its private `CARGO_HOME` (under the target directory, absolute or relative, or the checkout's `target/` for a copy of the script) to be the same every run, the `rssig-*` extractions of an earlier run removed and the published crates' kept, the caller's registry index, downloads and configuration linked and the caller's home unchanged, a real directory Cargo downloaded kept unless the caller has one, nothing linked when the caller's `CARGO_HOME` is the private home however spelled (a link to it, a trailing slash, a `..`), and that no run touches this checkout's `target/`. `the_documented_package_sets_are_the_built_ones` parses the "Engine features" table of this document with `pulldown-cmark` and requires its host and `thumbv7em-none-eabi` sets to be the file's, in order. Version parsing, the three judgements and the table reading have tests on constructed inputs. On Unix, `lint_features_lints_every_ci_set` runs `make lint-features` (it needs GNU `make` and `sed`) with `CARGO=echo` and requires that it run exactly one Clippy command and nothing else, warnings denied, for the engine under each host set of `scripts/package-features.txt` and `verify` and for the application under each of `crl-fetch`, `system-roots` and `cli`, and that the target fails, running nothing, when it reads no host set (`LINT_SET_FILE=/dev/null`), that the dry run of `make lint` holds that of `make lint-features` and its `lint` rule runs it on a line that ignores no error, and that a stand-in Cargo failing one set (`msi` in the engine's loop, `system-roots` in the application's) fails the target with nothing run after that set (BUILD-T016). `lint_release_lints_every_test_only_feature_without_debug_assertions` (Unix) does the same for `make lint-release` (BUILD-T018): exactly the release Clippy commands of its sets and the workspace run, each test-only feature of the engine (read from the "Testing only" and "Fuzzing only" comments of `engine/Cargo.toml`) alone and in a combination, the features each of the application's dev-dependency, `fuzz/`, `limbo/` and `pkits/` enables for the engine (less `verify`) run as one set, every command passing `--config profile.release.debug-assertions=false` (so a `[profile.release]` in a Cargo configuration file and `CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS` cannot turn them on; a package override or `RUSTFLAGS=-Cdebug-assertions` in the caller's own environment still can, and CI has neither), no mention of debug assertions in the workspace manifest or a `.cargo/config` file, the dry run of `make lint` holding that of `make lint-release` on a line that ignores no error, and a stand-in Cargo failing one set or the workspace run stopping it there. |
| Architecture | `tests/repository/architecture.rs` and `engine/src/trust/tests/boundary_tests.rs` hold the [`ARCH-` entries](architecture-decisions.md): what Cargo resolves for the workspace has no foreign crypto library (`no_build_of_the_workspace_compiles_foreign_crypto`), the application starts no program (`the_application_starts_no_subprocess`), the engine takes from `std` only what is listed (`the_engine_reaches_nothing_outside_its_input`), and const-oid decodes an OID only where listed (`const_oid_decodes_an_oid_only_where_listed`). What each cannot see is in its comment. |
| Development commands | `tests/repository/cycle.rs` (BUILD-T022; see [Development cycle](#development-cycle)). `every_listed_target_has_a_help_line` requires every phony target of the Makefile to have a `## ` help text on its rule line, unless the test lists it as a helper of another target with a reason, requires each help text to belong to a phony target, and requires `make help` to print exactly those targets, `help` and `quick` first (with `MAKEFILES` set, which must not displace the Makefile). `quick_runs_only_what_lint_runs_besides_the_repository_tests` compares dry runs (Cargo as `echo`): every command of `make quick` is one of `make lint` but the repository tests and the toolchain note, `quick` keeps its formatting (all four crates), drift, repository-test and Clippy commands, and it ends with the note. `bare_make_runs_the_tests` requires bare `make` to run `cargo test --locked`, not list the targets. The help and `quick` comparisons each have a test that feeds a broken input and requires the problem (`a_target_without_help_or_with_stray_help_is_reported`, `a_help_listing_that_differs_from_the_help_texts_is_reported`, a planted extra command and a dropped command for `quick`). `lint_checks_the_documentation_without_warnings` (Unix) requires the dry run of `make lint` to run `cargo doc --no-deps --locked --workspace --all-features` with `RUSTDOCFLAGS="-D warnings"`, with and without `--document-private-items`, `make lint-doc`, run with a stand-in Cargo, to document exactly the engine's host sets of `scripts/package-features.txt` and `verify` and the application's three, each with `-D warnings` although the caller sets `RUSTDOCFLAGS` and `CARGO_ENCODED_RUSTDOCFLAGS`, to fail running nothing but the two workspace runs when it reads no host set, and to fail, running nothing after, when a set in either loop fails, the `lint` rule to run `lint-doc` on a line that ignores no error and the Makefile to unexport `CARGO_ENCODED_RUSTDOCFLAGS` (BUILD-T023), and then `scripts/lint-doc-tests.sh` to check the workspace with every feature and each package under the same reduced sets, a failure of which fails the target too (BUILD-T028). |
| Toolchain note | `tests/repository/toolchain.rs` (BUILD-T060; see [Development cycle](#development-cycle)). Runs `scripts/toolchain-check.sh`, which `make quick` ends with, with stand-ins for Cargo and rustup: a toolchain older than the newest stable is named, part by part as numbers (`a_toolchain_older_than_the_newest_stable_is_named`), and so is an older Clippy under a newer Cargo (`a_clippy_older_than_the_newest_stable_is_named_under_a_newer_cargo`); one as new or newer gets no note (`a_toolchain_as_new_as_the_newest_stable_gets_no_note`); with no stable named or no version of Cargo or Clippy the script says it compared nothing (`a_toolchain_that_cannot_be_compared_is_said_so`); it calls only `cargo --version`, `cargo clippy --version` and `rustup check`, the last with rustup's download limit and no retry (`the_toolchain_is_only_asked_about_and_the_download_is_limited`); every case exits 0. |
| Mutation run | `tests/repository/mutants.rs` and `mutants_selects_the_run` in `tests/repository/cycle.rs` (BUILD-T035; see [Mutants of the changed functions](#mutants-of-the-changed-functions)). The run itself is ignored. The others hold which functions a diff touches (`the_mutants_of_a_touched_function_are_chosen`), that the branch is read from where it left main to the working tree (`a_branch_is_read_from_where_it_left_main_to_the_working_tree`, Unix), what cargo-mutants is given (`cargo_mutants_is_given_the_changed_functions_and_every_test`, Unix), when no run is made (`a_run_with_nothing_to_try_is_not_made` and `a_base_git_does_not_know_stops_the_run`, Unix), that a new test target runs on each mutant (`the_tests_of_both_packages_run_on_a_mutant`), which statuses of cargo-mutants pass (`only_a_run_that_was_made_passes`), that the run ends as they say (`the_run_ends_as_cargo_mutants_does`, Unix), in which order a mutant meets the tests (`a_mutant_meets_the_quick_tests_and_then_the_slow_ones` and its neighbours on `scripts/mutants-cargo.sh`, Unix), when a stopped run goes on (`a_stopped_run_goes_on_only_where_nothing_has_changed`, `a_shard_and_a_tree_outside_git_start_afresh` and `a_run_made_to_its_end_is_not_gone_on_with`, Unix) and that the target selects the run, passes it the three variables and says how to install the tool. |
| Conditions of a check | `tests/repository/break_conditions.rs` (BUILD-T054, Unix): the run of `make break-conditions` ([below](#breaking-each-condition-of-a-check)), and its unit tests; `a_run_lists_what_no_test_fails_without` makes the run on a small package with an entry in each list of the report. `break_conditions_selects_the_run` in `cycle.rs` requires the target to select the run. |
| Test-code documentation | `tests/repository/lint_doc.rs` (BUILD-T028, Unix). `lint_doc_tests_reports_the_docs_of_test_code` runs `scripts/lint-doc-tests.sh` on a workspace it writes, with real Cargo and rustdoc, and requires a broken link to be reported on a `#[test]` function (indented, with other attributes, in a binary, in an integration test), in a test target without a harness, on a `cfg(test)` helper and on a `#[doc(hidden)]` item, a link to a dev-dependency to resolve, the workspace's files to be unchanged, one without the broken links to pass (a `#[test]` outside a test module that uses a dev-dependency included), and a link on a `fn` in a function body or a `thread_local!` static to stay unreported. It runs the script with a `CDPATH`, `-g`, `-O` and `-l` in `RUSTFLAGS`, a compiler cache that is not there and relative paths to Cargo, rustc and rustdoc, and requires a held lock, a failing `find`, and a module or a member outside the copied directories to fail the run, and a second workspace sharing the target directory to get a copy of its own. The script does not apply the levels of a `[lints.rustdoc]` table, so `no_manifest_sets_rustdoc_lints` fails on a manifest that mentions rustdoc. |
| Task tracking | `tests/repository/tasks.rs`. `TODO.md`: open entries only, each ID once, each number below its scope's row, each row's last taken just below its next one, each document of an open task; `an_open_entry_has_three_lines_or_is_listed_and_has_not_grown`. It cannot see a new task that takes an old, lower number. |
| Milestones | `tests/repository/milestones.rs` (BUILD-T036). `every_milestone_file_lists_each_task_once_and_names_its_release_task` has the form of `milestones/*.txt`; `every_open_entry_is_written_as_the_status_script_reads_it`; `an_open_task_a_milestone_lists_waits_only_for_tasks_it_lists`, so that no counted task waits for one outside the count, where the release task is open; `the_status_script_counts_a_milestone_from_the_tree` (Unix) runs `scripts/status.sh` on a scratch tree, its `gh` filter with `jq` where that is installed, as on CI's runner; `the_status_script_lists_each_scheduled_fuzz_run_until_it_is_handled` (Unix; BUILD-T045) does so for the [scheduled fuzz runs](fuzzing.md#a-scheduled-run-to-handle); `every_handled_fuzz_run_says_what_became_of_it` has the form of `fuzz/handled-runs.txt`. |
| Assertions that left a case | `tests/repository/moved_assertions.rs`, over `tests/moved-assertions.tsv` ([Assertions that left a case](#assertions-that-left-a-case) has the table's form and its homes). `every_row_names_an_assertion_that_left_its_case_and_a_home_that_is_there`; `no_verify_case_asserts_under_a_chain`; `a_row_is_wrong_when_its_assertion_is_still_made_or_its_home_is_not_there` and `only_what_path_gives_of_a_chain_has_its_home_there` feed rows of each right and each wrong form. |
| Release please | `tests/repository/release_please.rs` (BUILD-T076). `every_place_of_the_version_is_one_release_please_writes`; `every_title_type_has_its_group_in_the_changelog`; `the_workflow_runs_as_the_bot_on_main_alone`; `the_changelog_has_no_section_by_hand_after_0_3_0`. |
| Forms | `tests/repository/forms.rs` (DOC-T034). `every_task_document_has_the_form_or_is_listed_and_has_not_grown`; `the_description_given_has_the_form`, which `make pr-check` runs on a description; `the_templates_and_the_table_of_limits_are_those_checked`. A test named for each fault breaks the form in that way. |
| Citations | `tests/repository/harness.rs`. `words_quoted_from_agents_md_and_testing_md_are_in_them`: words that a file under `docs/` or `.claude/skills/` quotes right after it names AGENTS.md or testing.md, or before the name with "in" or "of", are in that document. One or two quoted words also start a heading, a paragraph, an item or a cell. A code span cites nothing, so a command's words go in one. |
| Harness version | `tests/repository/harness.rs`. `the_harness_version_is_the_history_pages_last`: the first line under the title of `docs/harness.md` begins "Version <number> " and links `docs/harness-history.md`, and the headings under that page's "Versions" are `### <number>: ...`, numbered from 1 with none left out or repeated, the last being that number. A later line of `docs/harness.md` that begins "Version <number>", and a `### <number>` heading of the page outside "Versions", fail too. It cannot tell a change that should have raised the number and did not (DOC-T046). |
| Names documents give | `tests/repository/names.rs` reads every Markdown file that says how things are now: not CHANGELOG.md or `docs/rfc/`. A code span, in the text or in the YAML block of a task scope under `docs/tasks/`, shaped as a Rust name (`snake_case`, `SCREAMING_CASE`, a `CamelCase` of two words or more, alone or as parts of an `a::b` path) is a word of the tree's code (every file but Markdown and the fixtures in the code directories, `Makefile` and `Cargo.toml`, though of `names.rs` only what follows `fn` or `mod`; and file names), is marked "(new)" right after, or is in `tests/repository/foreign-names.txt`, which holds no line that no document gives and no `*` line that takes a name rssig defines. A name of one word or in another language's casing is not read, and, as in the security review, a word in a comment or string counts. No line of rssig's own Rust source is cited (`path.rs:N`, `#LN`, `~N`, "line N", with a comma or "at" between, or a parenthesis, save before `~N`, the number also at the start of the next line; a path that does not start `engine/` is another project's when a name in `names.rs`'s list of references, such as webpki, stands before it on the line with no "rssig" after it; a project the documents come to cite is added to that list). An entry's test field is labelled "Unit tests:", each `snake_case` span outside parentheses in it is a `fn` or `mod` of a `.rs` file the field names, and a field that names a file names such a test or takes them all as "those of" the file. Each variant of a `PredictedDifference` enum under `engine/src/` is named in the glossary and in this document. |
| Reads of `details` | `product_code_reads_nothing_out_of_details` in `engine/src/trust/tests/boundary_tests.rs` (LIMIT-T055): the engine reads no value back out of an error's `details`, which are for a caller; what it needs of an error the error carries as typed values. The scan counts, in each source file, each form in which product code uses the word (`.details.insert(`, `.details,`), wherever a line breaks, and fails on a form or a count that is not listed there with its reason, and when one of the three names of `Gap::key` stands anywhere else but as an accessor's own. `every_use_of_details_is_found_in_its_form` holds a sample of each spelling. What it cannot find is in its comment. |
| Forms of decisions and the manifest | `tests/spec.rs`: an entry's "Decided by" has a form the [entry format](decisions.md#entry-format) lists, and each owner's answer in it its PR; the entry has the [length and shape](decisions.md#length-and-shape) given there. `tests/manifest.rs` (`the_manifest_is_in_its_canonical_print`): `tests/fixtures/manifest.json` is written two spaces a level with every character outside printable ASCII escaped, so a tool that rewrites its escapes fails. |
| Checks before a push | `tests/repository/pr_check.rs` (BUILD-T033; see [Checks before a push](#checks-before-a-push)). Runs `scripts/pr-check.sh` on repositories of its own, with a stand-in for `gh`: each check passes a good branch and fails one broken in that way; `the_workflow_makes_the_report_the_script_reads` reads the workflow for the report CI makes (DOC-T040), which `scripts/ci-state.sh` reads. A rebase is made on such a repository for each fact the script prints of one (DOC-T060). |
| Tests of the merge | `scripts/merge-check.sh` answers as its header says ([Checks before a push](#checks-before-a-push)) (`tests/repository/merge_check.rs`) |
| Library jobs | `tests/repository/ci.rs` (`the_library_jobs_run_every_command_once_between_them`, BUILD-T051) reads the jobs `library-features` and `verification-features` of `.github/workflows/ci.yml` and requires both to exist, their `run` lines together to be the commands the check lists, each once and nothing beside them, and no key on either job or its steps that could skip a command or hide its failure. A feature set the jobs gain or lose is changed in that list too. |
| MSRV job | `tests/repository/ci.rs` (`the_msrv_job_builds_on_the_declared_rust_version`, BUILD-T008): only the job `msrv` sees a newer language feature, so it must not come to build on another toolchain, or to skip or forgive a build. |
| Lint jobs | `tests/repository/ci.rs` (`the_lint_jobs_run_every_pass_of_make_lint_once_between_them`, BUILD-T052, Unix) reads the jobs `lint` and `lint-sets` of `.github/workflows/ci.yml` and requires both to exist, each of their `run` steps to be `make` with one target, or Clippy for macOS once, the commands those targets print in a dry run to be those `make lint` prints, each as often, and no key on either job or its steps, nor a variable, that could skip a command or hide its failure. A pass `make lint` gains is a step of one of the two. |
| Build cache | `tests/repository/build_cache.rs` (BUILD-T052, BUILD-T058; see [The build cache](#the-build-cache)). `every_job_restores_its_cache_and_a_push_to_main_alone_saves_it`: each job of `ci.yml` restores its own cache right after the toolchain is installed and ends with the save, whose condition is compared as text, and has no other cache step. `the_verdict_report_restores_what_verify_saved_and_saves_nothing` reads `verdict.yml`. `no_workflow_but_ci_saves_a_build_cache` reads every workflow: each use of the two actions is compared whole, and so is each step that keeps the fuzz, the limbo or the PKITS corpus; any other action must be on the test's list of those that save no cache, at the commit the list gives, and no job may call another workflow. `every_outside_action_is_used_at_its_pinned_commit` moves each use of an outside action in each workflow, the cache action's included, to another commit, a tag, a short commit and none, and requires each to be reported; a pin that moves is changed in the test too (`NO_CACHE`, or `PIN` for the cache action), and asked first (AGENTS.md, "Ask the owner first"). `a_cache_is_whole_stripped_and_restored_by_its_exact_name_alone` compares each of the two actions whole, but for its name, description and comments, with a text in the test, so a change to an action is made there too; it requires the build folders to be those `scripts/build-cache.sh` strips, and the cache action's commit and the restore of the corpus to be those of `fuzz.yml`. On Unix the script is run: `a_changed_input_names_another_cache` changes each input in turn, `nothing_built_from_our_own_code_is_kept` strips a copy of each folder the jobs build in, `cargo_compiles_our_own_code_after_a_strip_and_no_dependency` strips what the Cargo running the tests built and requires that it then finds an error in a changed source older than the build, and that it compiles no dependency again (an older Cargo than 1.100 builds in other folders, so there it compiles them again; a later one that does fails the test), `a_miss_or_half_a_restore_starts_from_nothing` and `both_sides_of_the_verdict_report_get_the_dependencies` cover the rest. That GitHub evaluates the condition, that a cache is found and saves time, and that the corpus is not evicted, no test here can show (BUILD-T057). |
| Release program | `tests/repository/ci.rs` (`the_verify_job_runs_the_release_program_with_stdout_closed`, BUILD-T029): only the job `verify` builds the release `rssig` program, so its closed stdout check must not come to be dropped, skipped or forgiven. |
| Optimised test dependencies | `tests/repository/ci.rs` (`only_cargo_test_compiles_the_dependencies_optimised`, BUILD-T051) requires the workspace `Cargo.toml` to hold `[profile.test.package."*"]` with `opt-level = 2` and nothing else, and no other profile but `[profile.release]`, whose settings it does not read: on `dev` the table slows `make lint` and `make package-check`, and a `[profile.test]` could optimise the two packages' own code. That `make lint-decoders` takes the setting back is checked in `tests/repository/cycle.rs`. |
| macOS runs | `tests/repository/ci.rs` (`macos_is_tested_daily_and_by_hand_and_on_no_push`, BUILD-T040) reads `.github/workflows/ci.yml` and requires a run on every push to main, on every pull request, on one daily schedule off the hour and when started by hand, and on nothing else, no job with an `if`, a `needs`, a `continue-on-error`, a `concurrency` or `permissions` of its own, a `verify` job that runs on its matrix, whose only key `os` has `macos-latest` for those two events alone, `ubuntu-latest` for every other job, the concurrency group and the condition under which a newer run cancels an older, each whole, and read permission alone. The expressions are compared as text, not evaluated; steps and timeouts are not read. |
| Fuzz seed exclusions | `tests/repository/fuzz_seed_exclude.rs` (`every_excluded_seed_fixture_exists_and_has_a_reason`) requires every line of `fuzz/seed-exclude.txt` to name an existing fixture in `tests/fixtures/` and give a reason, and no name twice; `every_seed_fixture_over_the_fuzz_input_limit_is_excluded` requires every fixture that would seed a target of `fuzz/targets.txt` and is longer than the `-max_len` of the Makefile's `FUZZ_FLAGS` to be listed, and fails if it finds no such fixture, so it cannot pass on nothing; `the_seed_script_skips_and_purges_an_excluded_fixture` (Unix) runs the script in a scratch tree and requires it to skip an excluded fixture, delete a hash-named byte copy, keep other files, and fail when the list is missing (BUILD-T025). |
| Fuzz entry points | `tests/repository/fuzz_entry_points.rs` (BUILD-T050). `every_entry_point_given_untrusted_input_has_a_fuzz_target_or_a_reason` holds `fuzz/entry-points.txt` to the sources of the two packages and of the targets; which functions need a line is in `a_function_given_untrusted_input_is_found_in_each_spelling`. It cannot see a parser that is not `pub`, a function given another type of input (such as `authenticode_digest`, given a `PeTrait`, or `Appx::identity`, given what `Appx::parse` read), whether what a target calls is that function and not another of its name, whether the target gives it the fuzzed input, or whether an `as` or a `none` is true: the reviewer checks those. |
| Fuzz workflow | `tests/repository/fuzz_workflow.rs` (BUILD-T043, BUILD-T047, BUILD-T048). `main_is_fuzzed_every_six_hours_and_weekly_and_no_push_or_pull_request_is` reads `.github/workflows/fuzz.yml` and requires: its name to be "Fuzz"; its events to be the schedule and the manual run with its `seconds`, and no other, a push or a pull request least of all; one `cron` line of every six hours and one weekly on Mondays, neither on the hour nor both at one time, at times [fuzzing](fuzzing.md#continuous-integration) states; `FUZZ_SECONDS` to name the weekly line; the concurrency group to be of the workflow, the branch and the schedule, where no newer run cancels a running one; `contents: read` as the only permission; one job, named "Fuzz all targets", with the timeout fuzzing.md states; and its steps to be the ones the test lists, each action pinned to a commit. Each mapping is held to its keys, so a job's own `concurrency` or `if`, a `queue` or a `timezone` fails it. Which commit that is, the check of the build cache holds. It does not read the runner's label, `CARGO_TERM_COLOR`, the text of the description and default of `seconds`, or the scripts of "Check the requested duration" and "Drop the inputs that failed". `the_rounds_of_targets_share_270_minutes` (Unix; BUILD-T077) runs the first, and `every_target_runs_and_each_that_failed_is_named` (Unix; BUILD-T077) runs `make fuzz` and `make fuzz-cmin` with a stand-in `cargo`. `an_input_has_twice_the_time_where_four_targets_share_the_machine` (Unix; BUILD-T079) holds the job's `FUZZ_JOBS` and `FUZZ_TIMEOUT` and what `make` does with both. `a_target_has_its_seconds_after_it_has_loaded_its_corpus` (Unix; BUILD-T080) runs `make fuzz` with a stand-in for libFuzzer. `the_inputs_that_failed_leave_the_corpus_of_their_target` (Unix; BUILD-T047) runs "Drop the inputs that failed" in a scratch tree and requires each corpus file with the bytes of an input that failed to go, from that target's corpus alone, and a `slow-unit-` input to stay. `lint_runs_clippy_on_the_fuzz_crate` (Linux, where the Lint job runs; BUILD-T048) holds the Clippy run on the fuzz crate that a pull request still gets, against an edit that drops it by accident; a change to `ci.yml` or the Makefile is high risk and reviewed whole. In `.github/workflows/ci.yml` it requires one step of the job `lint` to run `make lint`, with no key but `name` and `run`, that job's `env` to hold `CARGO_TERM_COLOR` alone, and the workflow to have no `env`. With no variable but `PATH`, it runs `make fuzz-lint` without its `fuzz-check` and with a stand-in `cargo`, and requires it to call `cargo clippy --manifest-path fuzz/Cargo.toml --locked -- -D warnings` and to fail when that call fails, and requires the dry run of `make lint` to list the same command. It reads no other part of the job, and Clippy itself does not run. |
| Text-only anyhow contexts | `tests/repository/typed_text.rs` (`no_code_attaches_a_typed_error_as_an_anyhow_context`) reads every `.rs` file under `engine/src` and `src`, and each file they compile in from elsewhere with `#[path = ".."]`, `#[cfg_attr(.., path = "..")]` or `include!` with any delimiter (resolved from the including file's directory, so a target that does not resolve fails, and so do a `path` attribute inside an inline module, a nested `cfg_attr`, another form of argument, and a `mod name;` without a `path` in a file compiled in from outside the two directories, whose module file the scan would not find), as tokens, so comments and string contents are skipped, and requires every `.context(..)` and `anyhow::Error::msg(..)` argument to be a string literal, a `format!` call, or `String::clone(..)` or `String::from(..)` (which the compiler keeps a `String`), and every `.with_context(..)` argument a closure without parameters returning one (its body may be a block). `VerificationError::from_internal` finds a typed error only as a chain entry, so a typed value attached this way would take the caller's default code ([CLI-006](cli.md#cli-006-the-outermost-typed-layer-of-an-errors-chain-gives-its-code-stage-message-and-details)). There are no exceptions; any `::msg` path segment is judged as `Error::msg` (an alias or `<anyhow::Error>::msg` too), and one passed as a function, a `context` or `with_context` named as a path (`Context::context`, `Error::context`, `<_ as Context<..>>::context`) and a `.context` or `.with_context` with a turbofish are reported, since their argument cannot be judged. A raw identifier (`r#context`) is its name; a `.context` followed by neither `(` nor `::` is a field and is skipped; a symbolic link it would read (either directory, a `.rs` file or directory under it, an included file or a directory on the way to one) fails the check, and a file whose name starts with `.` is skipped (no `mod name;` loads one), so by-products such as an editor's `.#name.rs` lock or a macOS `._name.rs` do not fail it. A `path` attribute on an inline module fails the check too. The check fails if either directory has no such call, so a scan that reads nothing does not pass. |
| `unsafe` only in the startup probe | `tests/repository/unsafe_scope.rs` (`only_the_startup_probe_allows_unsafe`, CLI-T019) requires every workspace lint table to have the `rssig` package's twin, equal to it but for `unsafe_code = "deny"`, the engine's to be the workspace's (`[lints] workspace = true`), a lint table in any other spelling to fail it, no Cargo configuration in the repository (a `.cargo/config*` at any depth but build output and the reference clones) to name `unsafe_code` or `unsafe-code` (`deny`, unlike `forbid`, gives way to `-A`), Cargo's list of the package's targets (`cargo metadata`) to hold only the library, binaries and tests, each declared under `src/` or `tests/` with no symbolic link on the way, and each target's own file among those scanned (no build script, example or bench, however the manifest spells them; a target's modules are found where it is declared), no `.rs` file (in any case) under `tests/fixtures/`, and, reading every `.rs` file under `src/` and `tests/` but `tests/fixtures/` (fixtures are data) and what they compile in from elsewhere as tokens (the scan of the text-only anyhow contexts, so comments and string contents are skipped), the `unsafe` keyword and the `unsafe_code` lint only where `src/lib.rs` forbids the lint and `src/startup.rs` allows it on its constructor and its `fcntl` call. `deny` lets any target allow the lint again, which `forbid` did not. Code in a fenced block (```` ``` ```` or `~~~`) or an indented block of a `///` or `//!` doc comment, of both packages, is read too, as a doc test is a crate of its own that no lint table reaches; a document taken as doc text, `#[doc = include_str!("..")]` (TEST-T050), is read the same way, every code block of it as code, whatever its tag; doc text in a form this reading does not follow, a block doc comment or another `doc = ..` attribute, fails the check. `the_unsafe_scan_sees_through_strings_and_skips_text` pins the scan, and `the_guards_helpers_find_lint_tables_links_and_rust_at_any_depth` its helpers. |
| Documentation examples | `tests/repository/doc_examples.rs` (TEST-T050; `every_rust_example_of_the_documents_is_a_doc_test`) reads every tracked `.md` file (the listing of the link check below), finds each code block rustdoc runs as a doc test (read with `pulldown-cmark`: an indented block, and a fenced block whose info string rustdoc reads as Rust, by a model of its tag rules that `the_tag_model_never_contradicts_the_running_rustdoc` runs against the toolchain's own rustdoc, as CI installs the newest stable; a string outside the small grammar the model reads, tags of ASCII letters, digits, `_` and `-` separated by commas, spaces and tabs, and `{..}` groups of `.word` and `word=word` attributes (so a malformed string, an `#id` group, `title="a.rs"` or a no-break space), or one with the `custom` tag, counts as Rust, and so does a block with a Rust tag that rustdoc skips, such as `rs` or `Rust`, which GitHub shows as Rust), and requires every document that has one to be the doc text of an item in `engine/src/tests/doc_examples.rs` or `src/tests/doc_examples.rs` (`#[doc = include_str!("..")]`), each declared by its package's library at its top level under `#[cfg(doctest)]` and no other attribute (read as tokens), so `cargo test --locked` compiles and runs it; one document is exempt, with its reason in the test: the `owner-question` skill, whose untagged block is a question's template. An exempt document must still have such a block. A run document must have a Rust block, and may hold no info string the model does not read and no block with a Rust tag that rustdoc does not run (`rs`, `Rust`, `rust,sh,no_run`, or a misspelt attribute such as `no-run` or `Ignore`, read in any case and with `-` and `_` ignored, as rustdoc's own help reads it); a block rustdoc skips must name a language the test lists (`sh`, `toml`, `json`, `text` and a few more), so a typo of `rust` such as `rsut` fails; its Rust blocks may not be `ignore`d, `ignore-<target>` (the examples run wherever the suite does) or `compile_fail` (which passes whatever the API), nor, outside a `test_harness` block, hold a `#[test]` function, in any spelling (`test` as an attribute anywhere in a `#[..]`, `cfg_attr` included), which a doc test compiles out (rustdoc builds only a `test_harness` block with `--test`). Both packages must be default members of the workspace with their library's doc tests on, and, as the resolved features are the whole workspace's on every platform, every member must be a default one and none may depend on another for one platform alone (`cargo metadata`). An example whose item or `# #[cfg(..)]` line needs a feature the run lacks is compiled out, so the reduced-feature runs of CI skip what they cannot build. A host item's or run block's cfg may hold only `all`, `any` and `feature = ".."` (not `test` or `doctest`, which a doc test never sets, nor `not(..)`, a platform or an empty `any()`), and each feature must be one `cargo test --locked` enables for that package (`cargo metadata`'s resolved features, unified across the workspace), so no example is compiled out of the default run. `the_doc_example_helpers_read_documents_as_rustdoc_does` pins how blocks, tags, cfgs, declarations and included documents are read. `the_stand_in_for_check_public_http_url_has_the_pinned_signature` requires the stand-in `docs/library.md`'s CRL-source example uses for the application's `check_public_http_url`, which the engine's doc tests cannot name, to have the signature the `rssig` package's doc test `CheckPublicHttpUrl` pins the real function to. |
| Markdown links | `tests/repository/links.rs` (DOC-T018; `every_markdown_link_and_fragment_reaches_its_target`) reads every tracked `.md` file (git's list, or without git every regular file, and link to one, under the root but build output in `target`, `fuzz/target`, `limbo/target`, `pkits/target` and `references/target`, another checkout, an editor's by-product and a link that leads nowhere; a link to a directory is not followed) and fails on a tracked file that cannot be read and on a tracked file GitHub renders as Markdown under another name (`.markdown`, `.MD`, `.mdown`, `.mkd`, `.mdx` and the like: `unread_markdown`), so a document is never linked to unread, with the same parser and options as the security documents (YAML front matter at the top of a file, which GitHub shows as a table, is skipped), and requires each relative link to reach a tracked file or directory by exact names (a differently cased name fails, as on GitHub), and its `#fragment` to name something GitHub gives an id. A link is an inline or reference-style link, an image, or a raw HTML `<a href>`, the `src` of `<img>`, `<source>`, `<video>`, `<audio>` and `<track>`, or the `srcset` of `<img>` and `<source>` (attribute values have their character references decoded, which are `&amp;`, `&lt;`, `&gt;`, `&quot;`, `&apos;`, `&nbsp;` and numbers, so a link written with another named entity is reported; a URL attribute is read as a browser reads it from GitHub's page, `a_raw_html_url_is_read_as_a_browser_reads_it_from_githubs_page`; the first of a repeated attribute is read; an HTML comment (which ends at `-->` or `--!>` and is empty as `<!-->` or `<!--->`), a bogus comment (`<!x`, `</ x`) and a processing instruction (which end at their first `>`), and an end tag (read as a tag, so a quoted `>` in its attributes does not end it), a code span, a code block, an autolink and a URL with a scheme or a leading `//` are no relative link). CommonMark escapes and entities are decoded by the parser; each path segment and the fragment are then percent-decoded on their own, as a browser reads them (invalid UTF-8 is a problem, `%2e%2e` is `..`, and a `%2F` is a character of its segment, which no file name holds, so it is a problem), and a `?query` is dropped, except that `?plain=1` shows a Markdown file as source, where only a line anchor names a position. A path resolves from the linking file's directory, or from the root when it starts with `/`; an empty path segment (`a//b`) and a path above the root are problems; a trailing `/`, `.` or `..` names a directory, which must exist; a directory without the slash opens too. What a fragment may name is GitHub's own rendering of scratch pages, read on 2026-12-31 through its contents API and in a browser (DOC-T023); each point has its test: a heading's id (`a_heading_slug_follows_githubs_rule`, `a_heading_id_is_made_of_the_text_a_reader_sees`, `a_heading_over_two_lines_with_a_footnote_or_with_no_word_has_githubs_id`), the `id` or `name` of a raw HTML `<a>` tag (`a_raw_html_tag_gives_an_anchor_or_a_link_by_its_own_attributes_alone`), ASCII letters of any case (`a_planted_broken_fragment_is_reported`), a directory's `README.md` (`a_fragment_on_a_directory_names_its_readme`) and the lines of any other file, or of a Markdown file with `?plain=1` (`a_line_anchor_names_lines_the_file_has`). Stricter than GitHub by choice: an empty path segment, a `%2F` and a backslash in a raw HTML link, which GitHub opens, since a checkout or another viewer need not; the `id` of a tag other than `<a>`; a fragment on the root when `.github` has a README, on a directory with a query or with another README beside its `README.md`; a range of lines that ends past the file, of which GitHub marks the lines there are; and a raw HTML heading, which GitHub gives an id and counts when it numbers a repeated slug (`a_raw_html_heading_is_reported_since_github_gives_it_an_id`), since a Markdown heading says the same. A tracked symbolic link is a file whose text no fragment names, and its own links are not read, as GitHub shows the path it holds (`a_symbolic_link_is_a_file_whose_text_no_fragment_names`). Unit tests feed in-memory repositories: the slug rule and its suffixes (`a_heading_slug_follows_githubs_rule`, `a_repeated_heading_slug_takes_a_numeric_suffix_as_github_does`), what a heading's id is made of, explicit anchors outside comments and code, CommonMark and percent decoding, a planted broken link (`a_planted_broken_link_is_reported`: a missing file, a differently cased name, an HTML link, an image, a missing directory, a path above the root, an empty segment, invalid UTF-8) and a planted broken fragment (`a_planted_broken_fragment_is_reported`: a renamed heading, a repeated heading's missing suffix, a line anchor on a heading target and a heading on a source file, a fragment on a directory without one `README.md` alone), and what is no relative link. The test fails if the scan reads no document or finds 500 links or fewer. |
| Security documents | `security_policy_and_review_exist_and_are_linked` requires `SECURITY.md` and `docs/security-review.md` to exist, `README.md` to link both, `SECURITY.md` to link the review and `docs/boundaries.md`, and `docs/boundaries.md` to link both (DOC-T008), so neither document is dropped or unlinked silently. Each of these files must be a regular file reached without a symbolic link, each name on its path listed exactly by its directory (so a differently cased name fails on a case-insensitive file system too, as a GitHub link would); a linking file with such a problem is not read, and one that is not UTF-8 is reported (`security_documents_must_be_regular_files_reached_without_a_link`). The linking files are parsed with [`pulldown-cmark`](https://crates.io/crates/pulldown-cmark), a pure-Rust CommonMark parser and a dev-dependency of the root package only, with GitHub's tables, strikethrough, task lists and footnotes. A link, inline or reference-style, with visible text (a character that is neither whitespace, nor a Unicode default-ignorable code point such as a zero-width space, a directional mark or a Hangul filler, nor the braille blank, or an image with a source inside it), counts when its target, before any `?` query or `#` fragment, resolves to that path from the linking file's directory, or from the repository root when it starts with `/`, as GitHub resolves it. An image, a link inside an image's alt text, a footnote and any link inside one (GitHub drops a footnote nothing references), a link with no visible text (empty, or only spaces or invisible characters), anything a reader sees as code (a code span, a fenced or indented code block) or as an HTML comment, a URL with a scheme (a letter, then letters, digits, `+`, `-` or `.`, then `:` before any `/`), an autolink, a fragment-only link, a target with an empty path segment (`a//b`, a trailing `/`), ending in `.` or `..`, or above the repository root, and the bare file name in text do not count (`a_security_link_counts_only_when_it_resolves_to_the_file`). CommonMark backslash escapes (`SECURITY\.md`) and entities (`security&#45;review.md`) are decoded by the parser and count. A percent-encoded target, a backslash that is no escape (`docs\security-review.md`, which this check does not read as `/`), a raw HTML link and link text that is only raw HTML or a sourceless image are not read, so a required link written so is reported missing; whether a fragment names a heading, and every other link, is checked by the Markdown links row above (DOC-T018). Footnotes are excluded whether referenced or not, since the check does not match references to definitions. `the_security_review_cites_paths_and_names_that_exist` reads the code spans of `docs/security-review.md`: one that names a repository path (from `engine/`, `src/`, `fuzz/`, `tests/` or `docs/`) must exist, as a directory when it ends with `/`, reached by exact names without a symbolic link or `..`, as the security documents are; a bare `.rs` name is reported; and one that is a Rust name with an underscore or an uppercase letter must occur as a whole word in a `.rs` file the document names (a comment or string counts), so a moved file or renamed function cannot leave the review priorities stale (`a_moved_file_or_renamed_name_in_the_security_review_is_reported`). |

Each rule has a test that feeds a broken copy and requires the expected
problem, including a description with an unquoted `: `, which makes the
frontmatter invalid YAML, a `name` with an uppercase letter, a space or a
reserved word, and a `name` and a `description` one character over their
limits (each also passes at the limit). The tests of the directory scan
(`committed_skills_*`) each create and remove a scratch directory under
Cargo's `CARGO_TARGET_TMPDIR`, named per test and process; the symbolic-link
cases run on Unix and the non-UTF-8 name case on Linux.

### Breaking each condition of a check

`make break-conditions` (`tests/repository/break_conditions.rs`, BUILD-T054)
finds the conditions of a repository check that no test of the check holds. A
session runs it before the review of a pull request that adds or changes one
(the `review-loop` skill, "Before a review"). It is on demand: `cargo test`,
`make quick` and CI do not run it. cargo-mutants (27.1.0) cannot do this: it
changes libraries, binaries and procedural macros alone, never a test target,
and takes no operand out of a chain and no alternative out of a pattern.

What it breaks: each function, constant and static, but a test's, that differs from where the branch
left `origin/main`, uncommitted changes and new files included, in
`tests/repository.rs` and the files of `tests/repository/`.
`make break-conditions CHECK=tests/repository/names.rs` breaks all
those of that file. In them it makes these changes, one at a time:

| What | The change |
| --- | --- |
| an operand of `&&` or `\|\|` | taken out; a `let` that binds a name stays |
| the condition of an `if` that is no chain | taken to hold, and taken not to |
| the condition of a `while` that is no chain | taken not to hold |
| the condition of an `if` or a `while` with a `let` that binds a name, a chain or not | taken not to hold |
| the pattern of a `let ... else` | taken not to match |
| a comparison, a negation or a `matches!` that is a closure's whole body | taken to hold |
| a `match` arm, but one of alternatives (each goes alone) and one that takes everything | taken out |
| the guard of an arm or of `matches!` | taken out |
| an alternative of a pattern | taken out |
| a fixed value inside a pattern (a literal, a range, a constant or a variant without fields) | widened to `_` |
| a slice pattern with no `..` | widened to let more follow |

The last two alone widen a pattern. What else a check can get wrong (an
argument, a text, one function in place of another) has no list that ends, and
is the reviewer's to try. Nor does it change the calls of a chain that are no
condition by their form, such as a `filter` on a function, or a comparison, a
negation or a `matches!` that is a value: a function's last line, or what a
`let` or an argument is given.

It copies the files git does not ignore to `break-conditions/` under Cargo's
`CARGO_TARGET_TMPDIR`, with a target directory of its own, and compiles all the
changes at once: each place becomes a `match` on a number the program reads
from its environment. For each change it then runs the tests of that file that
reach the place, ignored ones left out. Those that pass with the copy moved away
run twice, with it away and with it back, and a change is caught when one of
them fails both times; for any other change all of them run with the copy back. A run that
does not end in ten seconds beyond ten times what its tests usually take counts
as a failing one, and what it left in its process group is ended with it.
The git a test runs finds the copy's own repository, none around it and none the
caller's variables name.
Stopped by hand, `make break-conditions` ends the runs under way within about a
second.

The changes run side by side, and the quick tests of one share a process.
A test that fails when run so with nothing taken out would seem to catch
changes, so each is first run that way, as many at once as the changes will be.

It prints, each with its file, line and function:

- **no test fails without**: the gaps. Read each: one that changes no outcome
  for an input the check could be given is left, or better, the condition goes;
  each other gets a row in a unit test;
- **only a test that reads the checkout fails without**: the committed files
  hold the case today, and no test gives the check one of its own. None
  of those that pass with the copy moved away failed both ways by itself, so a test that breaks a
  committed text itself counts as one that reads the checkout: read it before adding a row;
- **no test of the file reaches**: tests of other files are not run;
- **not tried**: what the compiler refuses, with its error, or the run cannot
  read, such as a condition in a constant function, in a macro of its own
  syntax or in one that is an item, or a `let` whose names borrow a value
  made in it. A `match` that would lack an arm is counted and not listed.

It takes from seconds to somewhat over a minute; for
`tests/repository/pr_check.rs`, whose tests run the script, and for its own
file, whose tests make such runs, some minutes. Its status is 0 whatever it lists, so it decides nothing. It
fails when a test fails with nothing broken, alone or beside others, or the copy
does not compile as it is.

### Assertions that left a case

`rssig verify` prints an answer (`schema_version` 2): who signed, by subject
and SHA-256, and no decoded certificate or CRL. A `verify` case asserts only
what the answer holds, so an assertion a case made of another member is made
somewhere else, and `tests/moved-assertions.tsv` says where. The table has one
row for each assertion that left a `verify` case because the answer does not
hold its member. Its fields, separated by tabs, are `case`, `kind`,
`pointer`, `home` and, for some rows, `value`:

- `case`: the ID of the `verify` case.
- `kind`: the member of `expect` that held the assertion (`json`,
  `json_absent`, `contains`), or `length` for the length a list was asserted
  at.
- `pointer`: an RFC 6901 JSON Pointer into the result the case asserted, not
  into the answer: `/results/0/signatures/0/trust/required_eku/oid` names a
  member no answer has.
- `home`: what makes the assertion, in one of three forms.
  `case:<id>:<pointer>` is a case that makes it at that pointer, a `verify`
  case of a member the answer has under another name or a `parse` case of a
  decoded field. `test:<file>::<function>` is a Rust test.
  `reason:<name>` says why nothing has to make it; the names are the list
  `REASONS` in `tests/repository/moved_assertions.rs`, each for one member.
  It holds `one-role`: a CRL of a result had one role, `supplied`, whichever
  CRL of the trust store it was (TRUST-006), so the member told nothing
  apart.
- `value`: the value the case asserted, as JSON, on a row whose home is the
  library test below and whose kind is not `json_absent`, and on no other.

A row whose home is
`test:engine/tests/result_members.rs::the_library_gives_what_a_case_asserted_of_a_member_the_answer_leaves_out`
is an assertion of a member the library's result gives and the command does
not print: a certificate's decoded fields, the certificates a signature
carries, a path's purpose and its lifetime-signing mark, a CRL's header. That
test runs the library on the case's file under the case's options, read from
the case's command as `rssig verify` reads them, builds a document from the
library's objects (`VerifiedSignature`, `CertificatePath`, `Timestamp`,
`x509::Certificate` through `inspect::certificate`, `x509::Crl`) laid out as
the result the case asserted was, and asserts each such row of it: the value
at the pointer for `json`, the fragment for `contains`, the list's length for
`length`, and for `json_absent` that the member's parent is an object without
it. The document holds the verified signatures in their order and the CRLs
of `Verification::crls`. A case the test cannot run (more than one file, a
CRL source, an option it does not read, a file the library rejects) fails
it, and its rows take another home.
`a_row_fails_when_the_library_gives_something_else` holds that each kind of
row can fail.

The repository test (`tests/repository/moved_assertions.rs`, in the table
above) holds each row to an assertion that is gone from its case and to a
home that is there, and fails a `verify` case that asserts under a
`trust/chain`: a case asserts a path by `path`, its certificates by `sha256`
and `subject`. So:

- a change that renames a case or a test a row names renames it in the row;
- a change that removes an assertion from a `verify` case adds a row for it,
  or repoints the assertion in the same case, so that none leaves unseen;
- a change that moves an assertion again gives its row the new home.

The table cannot show that no assertion left without a row: the reviewer of
a pull request that removes assertions compares the cases before and after
it.

### Skill field limits

Claude Code's skills page makes every frontmatter field optional (`name`
"Defaults to the directory name") and states no length or character set for
either field. It says that "Claude Code skills follow the Agent Skills open
standard", and that for a skill uploaded to claude.ai, sent to the Skills API
or packaged, "The Agent Skills spec and the Skills API requirements define
everything else those paths validate"
([Extend Claude with skills](https://code.claude.com/docs/en/skills), the
introduction and "Using skill frontmatter outside Claude Code", read
2026-12-01). A project skill is meant to work on those paths too, so the
limits checked are the ones Anthropic's Agent Skills pages state, in the same
words on each:

> `name`:
>
> * Maximum 64 characters
> * Must contain only lowercase letters, numbers, and hyphens
> * Cannot contain XML tags
> * Cannot contain reserved words: `anthropic`, `claude`
>
> `description`:
>
> * Must be non-empty
> * Maximum 1,024 characters
> * Cannot contain XML tags

— [Agent Skills](https://platform.claude.com/docs/en/agents-and-tools/agent-skills/overview),
"Skill structure", "Field requirements", read 2026-12-01; the same list is in
[Skill authoring best practices](https://platform.claude.com/docs/en/agents-and-tools/agent-skills/best-practices),
"Skill structure", and, abridged, in
[Using Agent Skills with the API](https://platform.claude.com/docs/en/build-with-claude/skills-guide)
"Creating a Skill" (the "Skills API requirements" the Claude Code page
links), both read 2026-12-01. The existing check that a `description` is
nonblank covers "Must be non-empty".

How they are read:

- "lowercase letters" is read as ASCII `a`-`z`, the stricter reading; a
  lowercase letter outside ASCII fails. "numbers" is `0`-`9`.
- "Cannot contain reserved words" is read as a substring in any ASCII case
  (so `Claude-x` is reported for the word as well as for its capital): the
  best-practices page lists `anthropic-helper` and `claude-tools` under
  "Avoid: Reserved words".
- A `name` made only of `a`-`z`, `0`-`9` and `-` holds no XML tag, so that
  requirement needs no separate check. The `description` requirement against
  XML tags is not checked: the pages do not say what counts as a tag, and
  Claude Code itself shows a description's angle brackets escaped (DOC-T016).
- "characters" is read as Unicode scalar values (Rust's `char`), the plain
  reading; the pages name no encoding. The value counted is the one YAML
  parses, so the final line break a `>` or `|` block keeps (without `-`) is
  counted too.
- Nothing is checked that the pages read here do not state: no requirement
  on a leading, trailing or repeated hyphen. The Claude Code listing's 1,536
  characters for `description` with `when_to_use` is a truncation, not a
  limit, and the 1,024 limit is below it. The Agent Skills standard at
  agentskills.io, which the Claude Code page also links, was not reachable
  when this check was written and is not cited.

## Invariant inventory

See [coverage by invariant](coverage-inventory.md) and the maintained
`tests/coverage-inventory.json` case/error/producer index. Cargo tests validate
its references; it records open gaps separately from existing evidence.

Retrieval cases can provide `crl_responses` (URL to fixture filename),
`crl_errors` (URL to the fetch-error kind the injected source returns instead:
`denied`, `failed`, `abort` or `unknown`; it reads no file and requires
`crl_responses`; an unmapped URL is `failed`),
`crl_response_pad_to` (URL of `crl_responses` to the size, at least its file's
and at most 16777216, that its body is zero-padded to, so that a source built
on `fetch_each`, which answers each listed point by its URL, returns a body over
a size cap without a large fixture; it counts toward the 67108864 total of
`pad_to` values a case may add up to, and the runner fails a case whose size
would cut its file) and `expect.crl_requests`
(exact ordered URL array, including failed requests).
`crl_public_http_only: true` (requires `crl_responses`; not allowed with
`crl_certificate_responses`, whose answers request no URL, nor with a
`crl_errors` URL the screen denies) makes the injected source screen each URL
with the built-in source's URL policy (`rssig::crl::check_public_http_url`,
CRL-037) before requesting it, and answer one it refuses as `denied` without
requesting it. It models the policy only, not the built-in source's caps on
requests, URLs or points per request, and resolves no name, so a case can
show offline that a name passes the policy
(`crl-037-fetch-public-http-check-passes-names-with-corp-not-a-whole-last-label`).
A case without `crl_responses` runs the built-in source itself, which is
offline only when it refuses every point before resolving: the runner does
not run such a case when its `input` or `inputs` fixtures list a point the
policy passes, when it reads no point from one, or when the case names a
file to verify in its command instead, and fails it instead.
`specification_no_case_runs_the_built_in_source_on_a_point_it_would_resolve`
checks that the policy refuses every point the fixtures of each such case
list, and `specification_the_crl_037_cases_are_refused_before_resolving` that
each CRL-037 case among them (`crl-037-fetch-builtin-source-denies-*`) expects
exactly those points denied.
An empty request array asserts no calls. The request expectation requires an
injected response map and never triggers real network requests itself.
`crl_certificate_responses` (lowercase SHA-256 of a certificate's DER, as the
certificate's report names it (PATH-031, CRL-T109), to an injected answer;
requires `crl_responses`) makes the injected source
respond to a request for that certificate with that alone, as
a source keyed by certificate or issuer does; none of that certificate's
listed URLs is requested. Such answers are not listed in
`expect.crl_requests`, which holds URLs only
(`crl-017-fetch-completes-the-path-without-a-crl-beside-a-revoked-path`,
`crl-034-fetch-by-certificate-answer-requests-no-listed-point`). Expectations
match listed fields only, so the absence of `crl_retrieval.failures` is
asserted with `expect.json_absent`
(`crl-034-an-answer-with-several-bodies-settles-the-status`) and by the named
test `crl_fetch_by_certificate_answer_leaves_no_point_failures`.

An injected answer is either that fixture filename or a scripted object, for what a
source can return and a URL-to-file map cannot say:
- `crls`: the bodies of the response, in order, each `{"file", "url"?, "pad_to"?}`;
  a body without a `url` is offered by certificate or issuer (whether it counts as
  an answer by certificate is CRL-034's). `pad_to` zero-pads
  the body to that many bytes (at least the file's size, at most 16777216, and the
  `pad_to` values of a case add up to at most 67108864), so that a source can
  return a body over a size cap without a large fixture. A `pad_to` of the
  file's own size pads nothing, so that body is held to the caps as an
  unpadded one is; the case total still counts every `pad_to` value, so it
  is the stricter bound.
- `failures`: the failures of the response, in order, each `{"kind", "url"?}`
  with `kind` one of `denied`, `failed`, `abort` and `unknown`. When some
  listed point is left that no body or failure named, the first one without a
  `url` answers those points, unless a body answered by certificate while
  retrieval had not aborted (an abort anywhere in this response cancels this,
  one naming a URL included:
  `an_abort_naming_one_point_does_not_relabel_the_others`) and it is no abort,
  or another failure without a `url` is an abort and this one is not
  (`the_first_of_two_aborts_without_a_url_answers_the_points`). Otherwise, with no point
  left (`a_failure_without_a_url_is_recorded_as_it_is_when_every_point_was_named`),
  and for every later one without a `url`, it is recorded as it is, for no
  point (`engine/src/retrieval.rs`, around the `whole_request` handling, and its unit
  tests). Nothing is asked after an abort, so no earlier response can hold one
  (`abort_stops_every_further_request`).
- `error`: one `{"kind", "url"?}`, the source failing the whole request
  instead of returning a response. It excludes `crls` and `failures`, and an
  answer holds at least one of the three.

The runner does not check a padded scripted body against the request's byte
allowance: a source that returns more than it may is a case (`pad_to`), and the
engine judges the size. Any other answer over the allowance, plain or a
scripted body without `pad_to`, fails the case instead, so an oversized body is
always given on purpose. A scripted body is judged by what the bodies before it
left of the allowance, counted as the engine counts it: a body within the caps
spends it, one over them does not.

The cases pin the code and the cause of each failure, not that a failure naming
no URL is recorded once per listed point; the unit test
`a_failure_without_a_url_in_a_response_answers_every_point` in
`engine/src/retrieval.rs` pins that.

A scripted `url` must be one of the points this request carries, in any
spelling that normalizes to it: the two are equal once each is parsed and
serialized as the WHATWG URL Standard does (the `url` crate's `Url`), which
lower-cases the scheme and host and drops a default port. The engine matches a
source's URL to a listed point the same way, and the report keeps the
source's spelling when it passes screening
(`crl-055-a-failure-naming-the-point-by-a-clean-spelling-is-recorded-as-given`,
guarded by `specification_a_point_named_by_a_clean_spelling_is_spelled_otherwise`),
otherwise the point as listed (the two CRL-055 withheld-spelling cases, guarded
by `specification_a_point_named_by_a_withheld_spelling_fails_screening`).
The runner fails a case whose URL is not one of them, and its message
prints the listed points. A point shared by two certificates is carried by
each request (CRL-050), so a scripted `url` answers it for every certificate
asked by URL, and the runner's source, which keeps no cache, is asked for it
each time:
- a point that fails is requested and recorded for each certificate
  (`crl-051-a-failed-point-is-asked-and-recorded-for-each-certificate`);
- a scripted answer for a later certificate may name a point an earlier
  certificate's request used, because the later request carries it too
  (`crl-050-a-certificate-whose-point-another-used-is-still-asked`; the runner
  fails the case if the request leaves the point out);
- a certificate given an injected answer by certificate requests none of its
  own points, and a point its answer leaves unused is still carried by a later
  certificate, whose URL answer then requests it
  (`crl-050-a-point-left-unused-is-offered-for-a-certificate-of-another-issuer`:
  the signer is answered by certificate, and the issuer's certificate is the
  one the URL answers).

All of these run on `crl-chain-shared-crl-dp.exe`. A
URL that went stale or was mistyped therefore cannot turn a case about the point
into one about a URL outside the request; the engine's handling of one outside it
is unit-tested
(the tests CRL-055 lists, among them
`a_whole_request_error_naming_a_foreign_url_is_not_attributed_to_the_certificate`;
a case that names one on purpose is CRL-T059).

The runner also fails a case whose `pad_to` would cut its file, and a case with an
injected answer, plain or scripted, that nobody requested (a stale certificate
hash, or an engine that stopped asking; a case does not carry one for a
certificate it never asks about). A response keyed by URL (`crl_responses`) may go
unrequested: a
case maps one to show that nothing is asked
(`crl-018-forged-local-asks-nothing`, `crl-002-no-next-update-local-asks-nothing`),
and `expect.crl_requests` is what fails it if the engine starts asking. The schema
cannot express these run-time rules; an implementation enforces them itself.
A scripted answer with any problem is never sent: the runner names every
problem of the answer first, then the source aborts, so the engine never runs a
response other than the one the case scripts
(`specification_an_answer_with_a_problem_is_never_sent`).
They hold for every case with an injected answer, plain or scripted, including
older ones such as the `crl-034-fetch-by-certificate-` cases.

The cases with a scripted answer, and those of CRL-045, CRL-048 and CRL-049, are
listed below.
Some cases run the same input under different entries, since a case names one:
`crl-048-a-body-that-is-not-a-crl-is-never-evidence` and
`crl-049-a-body-that-is-not-a-crl-is-recorded-for-the-point-it-left`, and
`crl-045-body-over-the-size-cap-is-no-answer`,
`crl-046-an-over-cap-body-reports-the-cap-it-hit` and
`crl-049-an-over-cap-body-is-recorded-for-the-point-it-left`; beside the
shared result code, each pins its own entry's part:
- `crl-026-url-less-denial-answers-the-listed-point`
- `crl-026-whole-request-failure-answers-the-listed-point`
- `crl-047-url-less-abort-is-reported`
- `crl-047-url-less-abort-beside-another-failure-marks-the-point-not-tried`
- `crl-026-url-less-unknown-failure-answers-the-listed-point`
- `crl-026-url-less-failed-failure-answers-the-listed-point`,
  `crl-026-whole-request-denial-answers-the-listed-point` and
  `crl-026-whole-request-unknown-failure-answers-the-listed-point`
- `crl-047-whole-request-abort-is-reported` and
  `crl-047-an-abort-beside-a-revoking-crl-leaves-the-result-unmarked` (a
  definite result after an abort keeps its code, unmarked)
- `crl-026-a-failure-naming-the-point-is-recorded-for-it`
- `crl-055-a-failure-naming-the-point-by-a-clean-spelling-is-recorded-as-given`
- `crl-034-an-answer-with-several-bodies-settles-the-status`
- `crl-049-a-body-that-is-not-a-crl-is-recorded-for-the-point-it-left`,
  `crl-049-an-over-cap-body-is-recorded-for-the-point-it-left` and
  `crl-049-a-body-past-the-retained-crl-cap-is-recorded-for-the-point-it-left`
  (CRL-049: a refused body naming no URL is recorded for the point it left,
  with the point's URL, and the point has no other entry)
- `crl-048-a-body-that-is-not-a-crl-is-never-evidence`
- `crl-048-a-crl-of-another-issuer-is-never-evidence`
- `crl-048-a-crl-signed-by-another-key-is-never-evidence` and
  `crl-048-an-authentic-crl-from-a-source-revokes` (CRL-048: a source is never
  trusted; its CRL is authenticated like a supplied one)
- `crl-048-a-fetched-crl-lists-a-certificate-it-was-not-asked-for` (CRL-048:
  a CRL returned for one certificate, whose issuer's key did not sign it, still
  revokes another certificate that the CRL's own key issued)
- `crl-045-body-over-the-size-cap-is-no-answer` (a body over
  the 8 MiB cap is no answer, so the result is `revocation_unknown` with no
  artifact; `crl-049-an-over-cap-body-is-recorded-for-the-point-it-left`
  pins its failure under the point, CRL-049)
- `crl-046-an-over-cap-body-reports-the-cap-it-hit` (CRL-046: the cap it hit,
  `limit`, `requested` and `used`, recorded for the point it left)
- `crl-070-a-spent-byte-allowance-leaves-the-point-not-tried` and
  `crl-070-a-byte-short-of-the-allowance-leaves-the-point-to-the-last-body` (CRL-070: four
  bodies within 8 MiB, none a CRL, that add up to exactly the request's
  allowance leave the point not tried, `resource_limit_exceeded` with `limit`
  and `used` both the allowance; one byte less leaves it to the fourth body,
  whose `invalid_crl` is recorded for it.
  Either way the result is `revocation_unknown`. The input lists one point,
  so the spent case pins the unanswered point, not several left over; that is
  `points_left_when_the_byte_allowance_is_spent_are_not_tried`)
- `crl-045-oversized-body-does-not-count-against-the-next` (two rejected 16 MiB
  bodies would reach the allowance if they counted)
- `crl-045-over-allowance-body-does-not-count-against-the-next` (bodies under
  8 MiB that together pass the 32 MiB allowance; they pad a certificate, never a
  CRL, so only the last body can answer whatever the CRL decoder accepts, and the
  artifacts show the fifth was not taken)

The CRL-050 and CRL-051 cases on `crl-chain-shared-crl-dp.exe`, which answer
by certificate, fail a point or deny it (its CRL-062 cases are described with
the `crl-062-` cases below):
- `crl-050-a-point-left-unused-is-offered-for-a-certificate-of-another-issuer`
  (the signer's answer by certificate leaves the point unused, so the issuer's
  certificate carries it and the URL answers it)
- `crl-050-a-certificate-whose-point-another-used-is-still-asked` (the URL
  answers the signer, and the issuer's certificate is asked carrying the same
  point: its scripted answer names it, which the runner accepts only for a
  point the request carries)
- `crl-051-a-failed-point-is-asked-and-recorded-for-each-certificate` and
  `crl-051-a-denied-point-is-recorded-for-each-certificate` (the point is
  requested for each certificate, fails or is denied each time, and each
  certificate's report records it)

The `crl-062-` cases, but the three of a response past the entry bound (below), pin CRL-062 on `crl-leaf-crl-dp.exe`, as the `crl-061-`
cases do for a body that does not load: the revoking CRL of the issuer is a
body rssig drops unread, padded over 8 MiB or (within the cap) past the
request's allowance, beside the issuer's good CRL, and the status is unknown
(`crl-062-an-over-cap-body-claiming-the-issuer-beside-a-good-crl-leaves-status-unknown`,
`crl-062-a-body-over-the-request-allowance-claiming-the-issuer-leaves-status-unknown`);
the same body older than the good CRL, or claiming another issuer, leaves it
good. `specification_the_crl_062_allowance_case_rests_on_the_engines_caps`
fails if a cap moves so that the allowance case would load or over-cap its
body. The three `crl-062-a-response-past-the-entry-bound-` cases pin a response of more than 64 bodies on `crl-chain-shared-crl-dp.exe`: the signer's request is given a scripted answer of 65 bodies, and its issuer certificate's request carries the good CRL of the signer's issuer that the dropped response could not. In the first, one body (mid-response, among 64 of another issuer) is the issuer's loadable revoking CRL, so only the engine's drop and its noting of each body give unknown (certificate_revoked if the bound stops dropping, good if nothing is noted); the other two (a refused body older than the good CRL, one of another issuer) are controls that the drop notes no more than it should, and pass without the bound. A response with bodies and failures past 64 plus the points is not reached by a case. `specification_the_crl_062_entry_bound_cases_rest_on_the_engines_bound` fails if the bound moves so that the answer would be loaded.
Three cases run `crl-leaf-crl-dp-multi.exe` against a source built on
`fetch_each` (`crl_responses` with `crl_response_pad_to`), whose first two
points answer a body padded over 8 MiB and whose third answers the issuer's good
CRL: the second over-cap body, the one `fetch_each` reports as a failure without
its bytes, claims the issuer and leaves the status unknown
(`crl-062-a-later-over-cap-body-claiming-the-issuer-beside-a-good-crl-leaves-status-unknown`,
which reached `ok` before CRL-T116), or is older than the good CRL, or claims
another issuer, and leaves it good (`crl-062-a-later-over-cap-body-older-than-a-good-crl-is-superseded`,
`crl-062-a-later-over-cap-body-of-another-issuer-is-skipped`).
`specification_the_crl_062_later_over_cap_cases_rest_on_the_engines_caps`
fails if the per-body cap moves so that the second body would load.

The `crl-045-` cases pin CRL-045. The two `does-not-count-against-the-next`
cases each fail if a rejected body counted against the bodies after it, which
was checked by changing the engine; the single-body case pins only that an
over-cap body is no answer. Their sizes are chosen against the engine's caps,
and `specification_the_crl_045_cases_rest_on_the_engines_caps` fails if a cap
moves so that a case would pass without testing what it says.
`specification_the_crl_070_allowance_cases_rest_on_the_engines_caps` does the
same for the two allowance cases of CRL-070, whose bodies must add up to the
allowance and to one byte less. The first case fails if the engine took an
allowance as spent only once passed, the second if it took one as spent a byte
early; both were checked by changing the engine.

Named tests in `tests/cli/crl_fetch.rs` check what the cases leave out:
- `crl_fetch_by_certificate_failures_are_serialized_for_the_listed_point`: the
  stage, problem type and title of each source failure, beside what the cases
  pin.
- `crl_fetch_by_certificate_a_body_that_is_not_a_crl_is_recorded_for_the_point_it_left`:
  the body's one failure, under the point, from a source written in Rust.
- `crl_fetch_by_certificate_a_body_over_the_size_cap_is_recorded_for_the_point_it_left`:
  the same failure as `crl-046-an-over-cap-body-reports-the-cap-it-hit`,
  from a source written in Rust, with the cap read from
  `rssig_engine::retrieval::MAX_CRL_BYTES` rather than written out.
- `crl_fetch_by_certificate_a_body_past_the_retained_crl_cap_is_recorded_for_the_point_it_left`:
  the same for a body of 65 CRLs, with the cap read from
  `rssig_engine::retrieval::MAX_RETAINED_CRLS`.
- `crl_fetch_by_certificate_a_body_is_recorded_without_its_redirect_target`:
  a body naming no URL, whose source reported a redirect target, serialized
  without `url` or `final_url` (CRL-055), which no case can express yet: a
  scripted body has no `final_url` (CRL-T064).

A refused body naming no URL is recorded for the point it left, in CRL-049's
order (since CRL-T054; before it, once without a URL and the point as
`crl_fetch_failed`), so the cases
`crl-049-a-body-that-is-not-a-crl-is-recorded-for-the-point-it-left`,
`crl-049-an-over-cap-body-is-recorded-for-the-point-it-left` and
`crl-049-a-body-past-the-retained-crl-cap-is-recorded-for-the-point-it-left`
pin it, one for each refusal.

A point shared by certificates of two issuers is expressible: the
`crl-050-` and `crl-051-` cases run `crl-chain-shared-crl-dp.exe`, whose signer
and issuer certificate list one point. The built-in source's deadline and
byte cap are not expressible in a case, because they need real HTTP, which a
case never makes. The built-in source's are
unit-tested without a network in `src/crl.rs`, which stays their
place. So is its DNS timeout (CRL-039, CRL-T015): the tests drive a lookup
that never answers and a clock set to a chosen point of the 30 seconds, so
they start no thread and wait for no time, and a test fails if the source stops
being `Sync`.

A case carries a `decision` (not used to run it): the ID of the entry it
pins in a decision index under `docs/`, such as `"decision": "CRL-001"` for
[CRL decisions](crl.md). The entry states the rule once, with its Status
(`Decided` or `Observed`), who decided it, whether it pins `acceptance` or
`diagnostics`, and its sources.
`tests/spec.rs` reads every `### PREFIX-NNN: title` entry in `docs/*.md`,
checks its fields, and checks that each case's `decision` names an entry and
that no entry names a case (`no_entry_names_a_case`), and that each entry
keeps to its length and has its Sources and a test or a case, but for three
lists of exceptions that only shrink (`every_entry_keeps_to_its_shape`,
[Length and shape](decisions.md#length-and-shape)). See docs/decisions.md, "Pinned expectations".

No two cases may repeat each other: `tests/spec.rs` fails on two cases equal
in every field but `id` (TEST-T014), reading `input` as a one-element
`inputs` and a long option's `--option=value` as `--option value`, as the CLI
reads an option that takes a value (no short form takes one, checked in
`src/cli.rs`). A second case on the same input, command and expectation must
differ from the first in its `decision` or be dropped. Its `TRACKED_REPEATS`
list of exempt pairs is empty (TEST-T047), and the test also fails when a
listed pair no longer repeats.

Every test build in the repository also enables the engine's test-only
`path-differential` and `crl-differential` features
([path differential](#path-differential), [CRL differential](#crl-differential)).

Every test build in the repository enables the engine's internal
`revocation-crosscheck` feature: the engine's tests through its self
dev-dependency in `engine/Cargo.toml`, the application's through its
dev-dependency on `rssig-engine` in the root `Cargo.toml`, and the detached
`limbo/` and `pkits/` crates, whose release profile keeps debug assertions
for it. Each test crate of the engine and the application includes a guard
that fails the build without it; the harnesses fail a run that compared no path (and found none unreadable by
design, PATH-027 or PATH-045) though an accepted row has CRLs.

After rssig accepts a path's revocation status, the cross-check re-runs
webpki's own revocation check with the CRLs rssig chose and panics on
disagreement, so every fixture case with CRLs also checks that rssig and
webpki agree. It keeps webpki strict (CRL-T100): an unknown status is denied
for every certificate, and webpki is handed a certificate's chosen CRL alone,
in runs of certificates whose issuers do not share a name with different
chosen CRLs (on a key rollover, the certificates of the same name are separate runs), so webpki
matching CRLs by issuer bytes cannot judge a certificate with another CRL.
Each run is checked from the certificate above it, made the anchor, down to
the run's lowest certificate. webpki's signature checks are watched (`Watch`):
one over a certificate of the path stands only under the key of the certificate
above it, no other of the same name and key, and none stands below the run. So webpki
judges the run on the accepted path alone, though a key stands there twice
(`a_root_key_that_stands_again_on_the_path_gives_webpki_no_way_past_the_run`)
or is written in two forms
(`a_key_written_two_ways_gives_webpki_no_way_past_the_stop`). For a
certificate with a predicted difference (below), what the failure predicted
could hide is proved apart: its own signature, that an issuer is a valid CA for
the usage (`another_path_hides_no_issuer_that_may_not_issue`), its CRL's
signature, issuer, expiry and scope, and for every issuer its path length without the self-issued
ones (`a_path_length_exceeded_either_way_is_caught_above_a_predicted_one`,
`another_path_hides_no_certificate_its_issuer_did_not_sign`,
`a_predicted_failure_hides_no_crl_that_does_not_count`).

Where rssig decides a certificate on purpose otherwise than webpki can, the
difference is typed, `crosscheck::PredictedDifference`, read from the chosen
CRL's data and never from rssig's verdict, with webpki's outcome predicted
exactly and a panic on any other (there is no allowlist). Where a name stands
twice so that webpki has another path (`another_path`), it may also reach its
limit of signature checks there, whatever the difference
(`webpkis_limit_of_signature_checks_is_no_status`). A CRL webpki cannot parse for
more than one of them is counted once, in the order of `PredictedDifference::of`:

- `WithoutNextUpdate` (CRL-002, CRL-T098): the chosen CRL has no nextUpdate,
  which webpki cannot parse. webpki must read its octets as rssig's reader
  predicts, and is handed no CRL for that certificate; the rest of the path is
  checked strictly.
- `IssuerRelativePoint` (CRL-010, CRL-056, CRL-T132): the chosen CRL has a
  nextUpdate and names its point relative to its issuer, which webpki cannot
  parse. webpki must reject its octets as rssig's reader predicts, and is
  handed no CRL for that certificate, whose scope `scope_name_holds` proves
  (below), under a respelled issuer too.
- `RoleWithoutPoint` (CRL-006): the chosen CRL has a nextUpdate and names no
  point, its role flag alone scoping it, which webpki cannot parse. It is checked
  as `IssuerRelativePoint` is.
- `EarlyCrlDate` (CRL-071): the chosen CRL has a nextUpdate and a date before
  1970, which webpki cannot parse. It is checked as `IssuerRelativePoint` is
  (`a_crl_dated_before_1970_is_a_predicted_difference`).
- `LongCrlValue` (CRL-076): the chosen CRL has a nextUpdate and a value longer
  than webpki takes. It is checked as `IssuerRelativePoint` is
  (`a_crl_with_a_long_value_is_a_predicted_difference`).
- `WithoutCrlExtensions` (CRL-077): the chosen CRL has a nextUpdate and is v1 or
  has no extensions. It is checked as `IssuerRelativePoint` is
  (`a_crl_without_extensions_is_a_predicted_difference`).
- `IssuerEncoding` (CRL-041): the CRL's issuer matches the certificate's only
  by CRL-041's comparison (ASCII case, ASCII white space, string type), not
  in bytes. Handed that CRL alone, webpki must return
  `UnknownRevocationStatus`.
- `RemoveFromCrl` (CRL-016): a removeFromCRL listing releases the certificate,
  which webpki revokes. Handed that CRL alone, webpki must return
  `CertRevoked`; the other certificates of such a path are checked as on
  any path (TEST-T033).
- `IssuerNameSpelling` (PATH-037): the certificate, or one below it, has an
  issuer written otherwise than the subject above it, which rssig's builder
  matched as OpenSSL compares names. Handed the certificate's CRL alone,
  webpki must return `UnknownIssuer`, before it judges that CRL, or, where a
  name stands twice so that it has another path, a failure
  that says nothing of a status (`Outcome::of_no_status`) or what the CRL's own
  predicted difference gives. So its
  issuingDistributionPoint's scope is proved here (CRL-T135): by webpki's
  matching, its role flags included (`webpki_scope_holds`), or by
  `scope_name_holds`, which a certificate that lists no points needs.
- `PathLength` (PATH-004): the certificate, or one below it, is an issuer whose
  pathLenConstraint webpki finds exceeded by self-issued issuers, which rssig
  exempts. Handed the certificate's CRL alone, webpki must return
  `PathLenConstraintViolated`, or what another path ends in, as above. The
  CRL's scope is proved here, both as for `IssuerNameSpelling`
  (`webpki_ends_as_predicted_where_a_renewed_key_meets_each_other_difference`).
- `CaSigner` (PATH-003): the path's signer is a CA. Handed any one certificate's
  CRL, webpki must return `CaUsedAsEndEntity`. What it then does not judge is
  proved here: the signer's validity and extKeyUsage as an issuer's, each issuer's cRLSign bit, and each
  CRL's scope as for `IssuerNameSpelling`, the signer's role by its cA
  (`a_wrong_acceptance_of_a_signer_that_is_a_ca_is_caught`).
- `ScopeName` (CRL-010, CRL-009, CRL-T126): the chosen CRL is a partition
  that matches the certificate by a name webpki 0.103.16 does not compare
  (anything but a URI of a point without reasons or cRLIssuer, or the
  issuer's name or an issuerAltName entry for a certificate with points),
  proved from the CRL and the certificate apart from rssig's matcher, a
  directoryName compared as CRL-041 compares names and any other name by its
  encoding, its role flags included (`scope_name_holds`). Handed that
  CRL alone, webpki must return `UnknownRevocationStatus`; rssig clears the
  certificate, so the CRL must not list it.
- `AnotherKey` (CRL-007): the chosen CRL is signed by another certified key of
  the issuer than the path's, which is proved here: it verifies under the key
  rssig recorded and not under the issuer's. Handed that CRL alone, webpki,
  which has the issuer's key alone, must return
  `InvalidCrlSignatureForPublicKey`, or what another path ends in, as for
  `IssuerNameSpelling`; rssig clears the certificate, so the CRL
  must not list it. That the key's certificate may sign for the issuer is
  pinned by CRL-007's cases, not by webpki.
- `RevokedAfterSigning` (TIME-015, TIME-017): the chosen CRL lists the
  timestamped signer, or the TSA (the path's first certificate), only with
  entries dated after its signing time (a TSA's token's time), and not
  after the CRL's thisUpdate, for
  affiliationChanged, superseded or cessationOfOperation (for the TSA,
  unspecified too), read from the CRL
  and the request's signing time.
  Handed that CRL alone, webpki must return `CertRevoked`. That the issuer's
  other CRLs let the listing be discounted is proved apart, by
  `confirm_discount` (below).

webpki finds any partition authoritative for a certificate without
cRLDistributionPoints, so the partition of a certificate that lists no point,
the extension absent or its list empty, is proved by `scope_name_holds`
(CRL-009, CRL-T136), whatever its predicted difference, after webpki's runs. So
is the partition of any certificate that names its point relative to its issuer or names none,
with or without nextUpdate, since webpki judges none of them (CRL-T132).
No partition is proved for one whose cRLDistributionPoints do not decode, and
the run panics.

Where rssig clears a timestamped signer, or the TSA, that a counting CRL lists
(authenticated, current, covering and at least as new as the chosen CRL, or of
any age under the issuer's own key when another key signed the chosen one),
`confirm_discount` reads every CRL and refused body of its issuer and panics
unless TIME-015 allows the discount (TIME-T015): every authenticated, current
listing is dated after the signing time for a reason that states no
compromise, whatever its CRL's scope; every covering one is in a usable CRL;
no CRL of the issuer's name that cannot be authenticated lists the
certificate, but for another CA's (CRL-018); and no current refused body claims
the issuer (CRL-061). A signer the chosen CRL releases (CRL-016) needs no
discount unless a CRL of other bytes counts against it, and neither does a listing
that CRL-016 does not count beside a chosen CRL that omits the signer. That no other CRL is
usable beside a release is not checked, nor is any CRL rssig did not choose
for any other certificate (CRL-T144).

A path with a certificate webpki cannot read by design (PATH-020, PATH-027, PATH-045) is not
cross-checked. Whether the path holds issuers of one name with keys their
CRLs do not name (`ambiguous_issuer_keys`) is read from the chosen CRLs and
must equal rssig's verdict, and where it does webpki, given every chosen CRL,
must fail on the whole path with `InvalidCrlSignatureForPublicKey`, where it can
pair the CRLs: not on a path with a predicted difference or a CRL with an
issuingDistributionPoint, or with no two such issuers written in the same bytes
(as a SET OF in two orders is not), which is counted as an unconfirmed rejection
and not compared further, as is one where webpki ends in a failure of another
path that outranks the CRL's (`an_ambiguous_rollover_of_two_algorithms_is_counted_unconfirmed`). A certificate whose CRL matches
its issuer only by CRL-041's comparison, not in bytes, must not be listed there, unless a
removeFromCRL listing releases it or, for the timestamped signer or the
TSA, its listing is discounted (TIME-015, TIME-017). webpki reads no anchor's keyUsage, so the
cRLSign bit of an issuer made the anchor of a lower run is not cross-checked,
but for one of a run whose certificates are judged alone, or of a predicted difference, read here. What was compared is
counted (`RevocationCrosscheckCounts`): the spec run, `make limbo` and
`make pkits` report the paths, the certificates confirmed, the certificates
taking each predicted path, and the unconfirmed rejections, and
fail a run that compared no path though an accepted row has CRLs. Predictions
made with rssig's own helpers, and what `confirm_discount`
reads of each CRL with them, are TEST-T041. Product builds never
enable the cross-check, and it is also compiled out without `debug_assertions`,
so release test runs skip it (its counts are then zero, and the spec run's
gate on them is skipped too).

These retrieval behaviors have unit tests only: no committed input can reach
them through the CLI, or, where noted, no case pins them yet:

- An error with `details.reason` `ambiguous_issuer_keys` is final for retrieval,
  because it names no certificate to ask about: every certificate on that path
  had a CRL (`crl-008-self-issued-rollover-with-both-crls-is-rejected`). No case
  runs it with a source;
  `retrieval::tests::issuers_that_cannot_be_told_apart_ask_nothing` does, with
  one that fails the test when it is asked.
- A certificate whose issuer name cannot be read is recorded as
  `invalid_certificate` for each listed point, and the source is not asked.
  Every certificate reaching retrieval has already been decoded from DER, and
  a decoded name always re-encodes, so no fixture reaches this branch.
- At most 64 CRL bodies, and bodies and failures together at most 64 plus one per point offered, in one source response
  (`crl_response_entries`). A scripted answer can reach it, and no case
  pins the limit's failure yet (LIMIT-T006); what its bodies claim for the issuer (CRL-062) is
  pinned by the `crl-062-a-response-past-the-entry-bound-` cases for more than 64 bodies and, for bodies and failures past 64 plus the points,
  `retrieval::tests::a_response_past_the_entry_bound_notes_its_bodies_for_the_issuer_they_claim`;
  `retrieval::tests::a_response_with_too_many_entries_is_not_used_and_the_run_goes_on` covers it,
  and `retrieval::tests::an_abort_in_a_response_past_the_entry_bound_still_stops_retrieval`
  an abort inside such a response.
- Supplied roots and CRLs over the retained-byte cap, which leave every
  certificate unasked (`retrieval_trust_bytes`): only the library can supply
  them, since the CLI loads at most the cap
  (`the_cli_never_supplies_more_than_the_engine_retains`), and no case pins the
  store at the cap yet (LIMIT-T008);
  `retrieval::tests::supplied_evidence_over_the_retained_byte_cap_asks_nothing_and_the_result_stands`
  covers it.
- Several points left once a request's byte allowance is spent: no case pins
  them, since the input of the CRL-070 allowance cases lists one point;
  `retrieval::tests::points_left_when_the_byte_allowance_is_spent_are_not_tried`
  covers several.
- The redirect target of a body naming no URL, withheld whether it is outside
  the request or one of its points (CRL-055): no case pins it, since a
  scripted body has no `final_url` (CRL-T064);
  `retrieval::tests::a_body_naming_no_url_is_recorded_without_its_redirect_target`
  covers both.
- The built-in HTTP source's kinds (a last request keeping its own failure,
  aborts when spent). Tests never use the network, so these are unit tests
  in `src/crl.rs`.
