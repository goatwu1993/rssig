# BUILD-T054 build: Run a break-each-condition check of a changed repository check before review

Task detail for **BUILD-T054** in [TODO.md](../../TODO.md), which keeps the ID,
title and checkbox. Opened by [INSPECT-T006](inspect-t006.md).

## Source

The "Review ledger" of PR #394 (INSPECT-T006), a high-risk pull request that
added a repository check, `tests/repository/decoded_field_homes.rs`, with two
unit tests of its own:

- rounds 2 to 8 each found a condition or a pattern arm of that check that
  could be removed or weakened with no unit test failing. The check's code was
  right each time; the fix was a wrong row or a pointer in a unit test;
- rounds 4 to 7 found nothing else in code or tests, and round 8 one such gap
  beside wording;
- each reviewer broke the file in its own way. Rounds 2 to 6 mostly removed
  arms and conditions, and round 3 also loosened one side of a comparison;
  rounds 7 and 8 weakened comparisons and widened or narrowed patterns, and
  round 7 named a helper function as a test. The ledger says how many single
  changes each of rounds 3 and 5 to 9 made, and names the gaps, not the
  changes.

Each of those rounds cost a whole-commit review on the model the scope named,
a push and a CI run.

## The task

Give a session a run it makes before round 1 of a pull request that adds or
changes a repository check ([glossary](../glossary.md): `tests/repository.rs`
or a file under `tests/repository/`):

- what is broken: each match arm and each condition joined by `&&` or `||` of
  the functions the diff adds or changes in that file, one at a time, by
  removal; the session decides whether a fixed list of weakenings (`==` to a
  looser comparison, a pattern to a wider one) is worth adding, since
  weakenings have no natural end;
- what is run: the tests that check the changed check, where it has them, on a copy of the tree with
  its own target directory ([BUILD-T053](../../TODO.md) is about that
  hazard);
- what is printed: the changes no unit test fails without. The session reads
  the list: one that changes no outcome for an input a result or a table could
  hold is left, and each other gets a row;
- where it is documented: docs/testing.md, and one line in the `review-loop`
  skill's "Before round 1", which adds a check and changes neither who
  decides, the rounds nor what merges (AGENTS.md, "Pre-1.0 flow", item 2).
  The harness's version rises with it ([harness.md](../harness.md)).

The session weighs first whether BUILD-T035's tool can be pointed at a test
target's own functions, which would make this task a setting of that run and
no new script; BUILD-T035's entry says it "does not reach the repository
checks' own parsers", and this task's session finds out whether that is the
tool's limit or the entry's choice.

## What it is not

- BUILD-T035, open, is for a cargo-mutants run over the functions a branch
  changes, and its entry leaves the repository checks' own parsers out.
  BUILD-T039, open, is for breaking each documented rule of
  `scripts/pr-check.sh`, a shell script. Neither entry asks for a Rust check
  under `tests/repository/` to be broken; whether BUILD-T035's tool could do
  it is the question above.
- [DOC-T048](doc-t048.md)'s "Mutants before round 1" is a line for the skill
  about the run over changed production lines. Its "The scope's paths" is the
  check that would have caught the two times PR #394's scope fell behind its
  diff, and holds that evidence.
- [DOC-T050](doc-t050.md) reads sentences against the code; this run tests
  tests.
