---
name: review-loop
description: >-
  Have the current PR or diff reviewed whole by another agent with
  /code-review, fix every valid finding, track what does not belong in this
  PR, and stop when a review leaves no real defect. Use on your own, without
  being asked, once a PR is marked ready for review and before it merges (a
  draft is not reviewed); also when asked to review a PR or diff.
---

Review and fix in this same turn, with no timer. There is no fixed number of
rounds: the session that owns the pull request decides by "Stop".

## Who reviews

A subagent that did not write the change (the Agent tool, on Opus):

| The change | `effort` |
|---|---|
| product code (`engine/src`, `src`; not comments or unit tests), its dependencies and features, a case, a fixture, an entry that pins acceptance, a move in CI's verdict report, or anything else that can move a verdict | `high` |
| all else | `low`; unsure: `high` |

A change that adds, rewrites or trims more than five decision entries:
several such reviewers at once, one for each five entries or part of five, at
most four. An entry counts when what it states changes: not when only its
number, its place, a link or a name in it does. Each
reviewer gets the whole change and a share of the entries, and checks every
statement of its share against the code, a test or the cited source. Together
they are one review and one ledger row, whose Reviewer cell says how many.

## Before a review

1. The change may move a verdict: `scripts/ci-state.sh verdicts <n>` passes.
2. The change adds or changes a repository check: `make break-conditions`, and
   each listed change that could alter an outcome gets a test row
   ([testing.md](../../../docs/testing.md), "Breaking each condition of a check").
3. The change alters a function: `make mutants`, and each missed mutant gets a
   test or a reason. It does not reach a condition inside `ensure!` or
   `matches!`: break those by hand
   ([testing.md](../../../docs/testing.md), "Mutants of the changed functions").

## Each review

1. Push, then start the reviewer beside CI. Give it:
   - the whole change: `git diff origin/main...HEAD` after a fetch, and
     `git log -1 --format=%B`. Never a fix alone, or what changed since;
   - the description, its ledger included, and the task's entry and document,
     or the owner's request;
   - these orders: run `/code-review` at the table's effort (`/code-review low` or `high`), then read the whole diff and the message;
     try `must_not_change` first; check each `covers` against its answer, or that its option loosens no check;
     look for the fuzz target of each new parser or public function given untrusted input, and hold to the code each line of `fuzz/entry-points.txt` that is new or whose function or target changed;
     read the head's checks and CI's verdict report before you report; run no complete suite.
   - where a scratch copy of the tree builds: in a `target/` of its own, never
     the checkout's, whose next test run would read the copy.
   - where it reports: its final answer, to the session that started it. It
     sends no message to any session.
2. Tell it what is no finding:
   - the description's wording, the attribution lines, line width;
   - a point the ledger judged, without new evidence.
3. When the head's checks have finished, judge each finding yourself against
   the code and the cited source. Its severity is a hint.

| The finding is | Then |
|---|---|
| valid, in a line this change adds or changes, or in `changes` or `done_when` | fix the cause; take the structural fix or say in the ledger why not |
| valid, elsewhere, a real defect or gap | a task |
| valid, elsewhere, style | drop it |
| "cannot happen", "is covered", "is unreachable" | name the test that fails when that stops being true; no such test: valid |
| wrong on the facts | say what it misread |
| "this is not stated" | name or add the test that shows it, not a sentence |
| a red check, or a moved verdict that is not explained | valid |

4. Every fix but a wording fix has a test that fails without it.
5. A fix that states something new: a fresh subagent checks it against the
   code or the source.
6. Add the ledger row, its Found cell naming each kind (real, code nit,
   document nit), amend, run the checks (take-task, "The work"), push all
   fixes at once.

Whatever you notice, not only a finding, ends as a fix, a task, or invalid
with its test. Never as a note.

## Stop

| After the last review | Then |
|---|---|
| nothing was pushed, and no real defect or gap was left | stop |
| a fix to code, a comment, a test, a check or a rule was pushed | review again, whole |
| only document nits were found, for the first review in a row | fix them, push, review again, whole |
| only document nits were found, for the second review in a row | fix them, push, stop |
| only wording was pushed | stop; ledger row `wording` |
| only a new task was pushed: its entry, number, document, milestone line | stop; ledger row `task` |
| a rebase was pushed | no review: pr-maintenance, "Rebase" |

Wording is a push that changes no code, comment, test, check or rule and
corrects no fact. A false count or name is a document nit, not wording.

A document nit is a small point in a document, a task text, the commit message
or the description (a wrong count, name or link) that changes no rule. Not
one: anything in code, a test, a script or a check, a code comment included,
and a point that changes what a rule means. A review with one of those starts
the count of two again.

A rule is what tells a user or a session what is accepted or what to do: a
decision entry, AGENTS.md, a skill, a contract document.

When reviews keep finding defects that fixes made, stop fixing one by one:
split the change or redo that part.

## Report

With the merge (pr-maintenance, "Merge"), from the ledger:

- how many reviews ran, and what made it more than one;
- what each found, by kind: product defect, missing test, wrong fact, text a
  rebase left, format, wording;
- what was tracked and where; what was invalid, and the test that guards it;
- a kind that a check could have caught becomes a task.
