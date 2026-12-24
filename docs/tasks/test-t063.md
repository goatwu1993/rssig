# TEST-T063 test: Give each gap `make break-conditions` lists for `cycle.rs` and `milestones.rs` a row, or a reason

Task detail for **TEST-T063** in [TODO.md](../../TODO.md), which keeps the ID,
title and checkbox. Opened by BUILD-T054 (PR #407).

## Source

`make break-conditions` ([testing.md](../testing.md#breaking-each-condition-of-a-check))
is run for a check a pull request adds or changes. The checks already on main
were never broken so, and a later change to one breaks only the functions it
touches. What the run listed on 2026-12-24, on main's `27e937a`, by file (all but the first under `tests/repository/`); run it again,
as a check may have changed since. The run's own file,
`tests/repository/break_conditions.rs`, is not in the table: it lists nothing
there.

| File | Tried | Caught | No test fails without | Only a test that reads the checkout | No test reaches |
| --- | --- | --- | --- | --- | --- |
| `tests/repository.rs` | 170 | 111 | 39 | 20 | 0 |
| `build_cache.rs` | 58 | 0 | 3 | 52 | 3 |
| `ci.rs` | 58 | 0 | 8 | 50 | 0 |
| `compatibility.rs` | 129 | 105 | 20 | 4 | 0 |
| `cycle.rs` | 25 | 11 | 3 | 11 | 0 |
| `decoded_field_homes.rs` | 118 | 98 | 20 | 0 | 0 |
| `doc_examples.rs` | 196 | 139 | 54 | 3 | 0 |
| `fuzz_seed_exclude.rs` | 10 | 9 | 0 | 1 | 0 |
| `fuzz_workflow.rs` | 59 | 0 | 6 | 53 | 0 |
| `harness.rs` | 163 | 136 | 22 | 4 | 1 |
| `links.rs` | 218 | 169 | 49 | 0 | 0 |
| `lint_doc.rs` | 0 | 0 | 0 | 0 | 0 |
| `milestones.rs` | 44 | 19 | 3 | 22 | 0 |
| `name_decoders.rs` | 138 | 2 | 1 | 0 | 135 |
| `names.rs` | 90 | 40 | 19 | 31 | 0 |
| `pr_check.rs` | 15 | 0 | 7 | 8 | 0 |
| `release.rs` | 115 | 93 | 15 | 7 | 0 |
| `tasks.rs` | 167 | 138 | 26 | 3 | 0 |
| `typed_text.rs` | 188 | 103 | 69 | 16 | 0 |
| `unsafe_scope.rs` | 83 | 57 | 17 | 9 | 0 |

All but three changes of `name_decoders.rs` are reached by ignored tests alone,
which the run leaves out since they compile the engine; the session decides whether a small test of its
own parsers is worth adding.

## The task

This task is two files with short lists, `tests/repository/cycle.rs` and
`tests/repository/milestones.rs`. The pull request that finishes it opens one
new task for the files left and moves the table there, so that no entry stays
open half done.

For each file, read the lists with
`make break-conditions CHECK=tests/repository/<file>`:

- a change that could alter an outcome for an input the check may be given gets
  a row in a unit test;
- one that cannot is a condition that does nothing: it goes, or a comment by
  it says what it is for;
- "only a test that reads the checkout fails without" is read last, and only
  where the committed file could lose the case.

Each fix changes a repository check, so the pull request is high risk.

## What it is not

- BUILD-T035, open, is for the product's code, and BUILD-T039, open, for
  `scripts/pr-check.sh`, whose test file, `tests/repository/pr_check.rs`, the
  run reads only as Rust.
