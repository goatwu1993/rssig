# DOC-T027 docs: Design a harness of structured, schema-checked records and a written scope for each task that a session with no memory can start from (owner decision)

Task detail for **DOC-T027** in [TODO.md](../../TODO.md), which keeps the ID,
title and checkbox. From [DOC-T026](doc-t026.md).

The owner, in the Claude conversation on 2026-12-22, on a proposal to
shorten the review loop: "i think instead of fixing the llop maybe should
fix the document harness with something more schemaful/structured?" This
task is the design of that. It is an owner decision because it changes
AGENTS.md "Task tracking" and the form of an entry; what follows is a
starting point for the question, not a decision.

## The owner's later direction

Later the same day, in the same conversation:

- "or should each session use spec driven design?"
- "eacb task, so the reviewer know the scope"
- "nah i agrre with you each task should have a sepc not each session.
  just i need you to design more. liek this time not until i asked then
  sdd is out. you should develop the harness that if i start a whole brand
  new session for 0.5.0 without memory, everything should still work
  smoothly"

They set two requirements for the design:

1. **Each task has a written scope** (the owner's "spec"; the glossary
   keeps that word for the cases), so the reviewer knows the scope.
2. **A brand-new session with no memory, started for the next release,
   finds that everything works.**

Two answers the owner selected or typed on 2026-12-22, to questions about a
rule this PR had written for the removal of a limit ([DOC-T026](doc-t026.md)
has both questions), set two more:

3. **Rules are generic, not written for one subject.** "should not you
   update the generic harness instead of writing how limit work in agents
   md"
4. **Whether a measured number is acceptable is judged by a subagent.** "a
   subagent should decide whether the number is acceptable"

And one more, typed the same day:

5. "i think agent md should only kept very meta wordings( like code start
   readyness, tdd, must read xxx when xxx, skills) etc?"

## Evidence

From the review ledgers of the 75 PRs merged from #260 to #336
([DOC-T026](doc-t026.md) has the method and its limits):

- 41.2% of the 2,109 findings were a wrong or stale fact in documents,
  decision entries, task text or comments, and 5.5% a count, ID, link or
  cross-reference that did not match.
- By the account of the limits redesign's session, one fact is written in
  four places, the commit message, the PR description, the task document
  and the task's entry, with measured numbers and names of functions and
  tests that go stale when code moves.
- By keyword, rebases conflicted in the changelog's "Unreleased" in 10 PRs
  and in a task or entry number main took first in 9.
- PR #296, which keeps the milestone's lists current and is still open, had
  at its round 69, on 2026-12-22, a ledger with 42 updates for another PR's
  merge: 13 headed "Update after round N" that begin "Rebased onto", and 29
  headed "Update for ...'s merge".

The precedent in this repository is `tests/cases.json` with
`tests/cases.schema.json`: data in one file, a stated form, and tests that
read both. `tests/fixtures/manifest.json`, `tests/decision-claims.json` and
`scopes.yml` are data files too.

## A staged starting point

The author's reading of requirements 1 and 2, not the owner's words: a
task's written scope is made before the code and says what the task changes
and what it must not, and a finding outside it becomes a task; and a cold
start is a session given one line ("coordinate the next release" or "take
<ID>") that finds everything it needs in the repository, so what the
coordination of 0.4.0 kept outside it moves in: the milestone's current
task list (in PR #296, not merged), which tasks are in flight, the prompt
a task's session is started with, how many sessions run at once and on
which model, and the steps after each merge.

Each stage stands alone, in this order of cost against what it removes.

1. **Tasks as data.** One file a task, holding its ID, type, scope, title,
   whether it waits on the owner, what else it waits for, its milestone,
   its workstream and whether a session holds it, with its written scope below.
   `TODO.md` and a milestone's lists and counts are generated from the
   files, or checked against them, and a new task's number is computed from
   the files, so the "Next task numbers" table and the counts kept by hand
   go.
2. **The changelog as one fragment a change**, joined at release, so two
   PRs never edit the same lines of "Unreleased".
3. **Decision entries with checked fields**: status, what the entry pins,
   its unit tests, "Decided by", and each source as a file and a line of a
   pinned commit. A test reads the fields; TEST-T052 checks some
   of them in today's prose form first.
4. **A measured number in one data file**, written by a committed harness
   and linked from wherever it is cited, never repeated. docs/testing.md
   "Measured figures" already has a figure's inputs in the tree; this stage
   is where the figures are kept.
5. **Coordination in the repository**: a skill or document that a
   coordinating session follows from a cold start, reading stage 1's files
   for what is open, held or waiting.

## What structure does not fix

- A schema checks form and references, not truth. A field can name a test
  that exists and still say something false about what it proves.
- The defects found late (45 production defects in round 4 or later) are in
  code, not in records.
- Prose stays where reasons are given: a decision entry's rule and why, a
  task's written scope. Less of it repeats a fact held elsewhere.

## Migration risk

- Size, counted at main `6f74dd1`: 267 open tasks in `TODO.md`, 77 task
  documents and 198 decision entries with a Status line in the indexes.
- Every working session edits `TODO.md`, and most edit an index. The first
  stage rewrites the file all of them touch, so it needs a moment when no
  other PR is open, or every open PR rebases across the change.
- The repository checks of today's form (`tests/repository/tasks.rs`, the
  index parser in `tests/spec.rs`) are replaced in the same change as the
  form they read, with tests that fail on the old mistakes.
- BUILD-T034 is an interim step for the conflicts that stages 1 and 2
  remove; if this design comes first, it is dropped.

## To put to the owner

Which stages to take and in what order, the form of a task's written scope, the file
format (the repository reads JSON with Serde and YAML in a test), and
whether `TODO.md` stays a generated file a person reads or goes.
