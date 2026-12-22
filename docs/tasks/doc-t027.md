# DOC-T027 docs: Design a harness of structured, schema-checked records and a written scope for each task that a session with no memory can start from (owner decision)

Record of **DOC-T027**, finished in PR #344. From [DOC-T026](doc-t026.md).

## Task scope

```yaml
outcome: >-
  A session given one line, "Take <ID>" or "Coordinate the next release",
  finds its steps in two skills and its data in checked files. Before, the
  steps were in the prompts a coordinator wrote from memory, and a task had
  no written scope.
changelog: none
changes:
  - "`.claude/skills/take-task/SKILL.md` and
    `.claude/skills/take-task/scope.md`: the steps of one task and the
    scope's template"
  - "`.claude/skills/coordinate-release/SKILL.md` and
    `.claude/skills/coordinate-release/cold-start.md`: the steps of a
    release and the two audit prompts"
  - "`.claude/skills/pr-maintenance/SKILL.md`: the fixed fields of a commit
    body and a description, a draft until the scope is checked, where the
    checks before a push are listed;
    `.claude/skills/pr-maintenance/commands.md`: the command of each GitHub
    step"
  - "`.claude/skills/review-loop/SKILL.md`: the reviewer chosen by effect
    and named once, the task scope as the scope of the review, the review
    starting when the pull request is marked ready"
  - "`AGENTS.md`: \"Start here\""
  - "`docs/harness.md`; `docs/glossary.md`: **task scope**;
    `docs/testing.md`: the rows \"Milestones\" and \"Task scopes and
    citations\""
  - "`tests/repository/harness.rs`: the scope's form and the quoted words;
    `tests/repository.rs`: the module and the two skills' names;
    `tests/repository/tasks.rs`: three items made visible to it;
    `tests/repository/milestones.rs`: the scope's `depends_on` in the
    status test and in the test of a waited task's line"
  - "`scripts/status.sh`: reads a scope's `depends_on` before the entry"
  - "`scopes.yml`: its comment names the pr-maintenance skill"
  - "`docs/tasks/path-t053.md` and `docs/tasks/crl-t129.md`: two worked
    scopes; `docs/tasks/doc-t034.md`: the proposed AGENTS.md;
    `docs/tasks/test-t052.md`: what TEST-T054 takes and the short quotes"
  - "`TODO.md`: the form of an entry; the tasks DOC-T030 to DOC-T035,
    TEST-T054, BUILD-T037 and BUILD-T038; sentences in the entries of
    DOC-T029, TEST-T053, BUILD-T033, BUILD-T034, CLI-T001, CLI-T018 and
    CRL-T133; `milestones/0.4.0.txt`: the new tasks' lines"
  - "`docs/tasks/build-t027.md`, \"Order\": DOC-T029 comes first;
    `docs/tasks/doc-t029.md`: PR #296 is closed;
    `docs/tasks/doc-t027.md`: this record"
must_not_change:
  - "anything under `engine/`, `src/`, `tests/fixtures/` or
    `.github/workflows/`, `tests/cases.json`, any decision entry"
  - "AGENTS.md outside \"Start here\": its shape is DOC-T034"
  - "how many review rounds a push gets: \"Every push, as today\""
entries_read: []
entries_changed: []
cases: []
done_when:
  - "`cargo test --locked --test repository`, `make quick` and `make lint`
    pass"
  - "`make status` prints the same count with and without the open pull
    requests"
  - "the cold-start audit, run once as the coordinate-release skill's
    section 6 says, leaves no valid gap that is not fixed or a task"
ask_first: >-
  answered 2026-12-22: it changes AGENTS.md and skills. Typed: "you should
  develop the harness that if i start a whole brand new session for 0.5.0
  without memory, everything should still work smoothly" and "maybe you
  should update skills and agents md instead sending them message". Through
  the selection prompt, each question and the label chosen.
  "Reviews mostly find wrong facts in prose: 41% of 2,109 findings were in
  documents, entries and comments, 9% in commit messages and descriptions,
  and 5% were product defects. How should that be fixed?" "Write less, check
  by machine".
  "Fixes feed the review loop: 238 of 556 rounds ran only because a push
  happened, and at least 220 findings were caused by an earlier fix. When
  should a push get another whole-PR review round?" "Every push, as today".
  "For the slimmed AGENTS.md you asked for (only meta wording), which rules
  should still be written out inline rather than behind a 'read this when'
  pointer?" "Short always-on list (Recommended)".
  "How should a session show that it has taken a task, so that no other
  session starts the same one and you can see what is in flight?" "Draft PR
  at once (Recommended)".
  "How should the stronger reviewer (Opus) be chosen over the cheaper one
  (Sonnet) for a PR's review rounds?" "By effect (Recommended)".
  "PR #296 (the hand-kept 0.4.0 plan, 69 review rounds, never to be merged)
  is rebased and re-reviewed after every merge. The draft adds a milestone
  file and a script that compute the same lists and counts. What should
  happen to #296?" "Close it; the file replaces it (Recommended)".
depends_on: [BUILD-T036]
touches: []
review: "sonnet: documents, skills, a script and repository tests; nothing
  under `engine/src` or `src`, and no case, fixture or decision entry"
milestone: "0.4.0"
checked_against: a9055a4 2026-12-22
```

## The owner's words

In the Claude conversation on 2026-12-22, on a proposal to shorten the
review loop: "i think instead of fixing the llop maybe should fix the
document harness with something more schemaful/structured?" And, on
instructions a coordinator sent to its sessions: "maybe you should update
skills and agents md instead sending them message". The second and the
request for a brand-new session below are the owner's word for changing
AGENTS.md and the skills at all.

Later the same day:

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
rule PR #339 had written for the removal of a limit ([DOC-T026](doc-t026.md)
has both questions), set two more:

3. **Rules are generic, not written for one subject.** "should not you
   update the generic harness instead of writing how limit work in agents
   md"
4. **Whether a measured number is acceptable is judged by a subagent.** "a
   subagent should decide whether the number is acceptable"

And three more, typed the same day:

5. **AGENTS.md holds only what is meta.** "i think agent md should only kept
   very meta wordings( like code start readyness, tdd, must read xxx when
   xxx, skills) etc?"
6. **A task is worked by a session of its own, not a subagent.** "i think
   nested session is still better as i can jump in"
7. **The owner chooses from a prompt, and does not type.** "you start asking
   me to type again. you should research , list pros cons ( citation if
   normal tasks) and prompt me to select ( wht is the feature call"

## The owner's answers

Through the selection prompt on 2026-12-22, each question as it was put and
the label chosen:

- "Reviews mostly find wrong facts in prose: 41% of 2,109 findings were in
  documents, entries and comments, 9% in commit messages and descriptions,
  and 5% were product defects. How should that be fixed?" "Write less, check
  by machine", whose text was "Only the first half: shorter fixed-form text
  plus CI checks, and the reviewer still reads everything."
- "Fixes feed the review loop: 238 of 556 rounds ran only because a push
  happened, and at least 220 findings were caused by an earlier fix. When
  should a push get another whole-PR review round?" "Every push, as today"
- "For the slimmed AGENTS.md you asked for (only meta wording), which rules
  should still be written out inline rather than behind a 'read this when'
  pointer?" "Short always-on list (Recommended)". The file shown with it
  holds the "Start here" block this task adds to AGENTS.md; the rest of the
  file is DOC-T034.
- "How should a session show that it has taken a task, so that no other
  session starts the same one and you can see what is in flight?" "Draft PR
  at once (Recommended)"
- "How should the stronger reviewer (Opus) be chosen over the cheaper one
  (Sonnet) for a PR's review rounds?" "By effect (Recommended)", whose text
  was "Opus when anything other than a comment or document changes under
  engine/src or src, when a case, fixture or acceptance-pinning decision
  entry changes, or when the verdict report lists a move; Sonnet otherwise."
- "PR #296 (the hand-kept 0.4.0 plan, 69 review rounds, never to be merged)
  is rebased and re-reviewed after every merge. The draft adds a milestone
  file and a script that compute the same lists and counts. What should
  happen to #296?" "Close it; the file replaces it (Recommended)", whose
  text was "#296 is closed unmerged once they are on main." The file and the
  script are BUILD-T036's.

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
- PR #296, which kept the milestone's lists current, had
  at its round 69, on 2026-12-22, a ledger with 42 updates for another PR's
  merge: 13 headed "Update after round N" that begin "Rebased onto", and 29
  headed "Update for ...'s merge".

The precedent in this repository is `tests/cases.json` with
`tests/cases.schema.json`: data in one file, a stated form, and tests that
read both. `tests/fixtures/manifest.json`, `tests/decision-claims.json` and
`scopes.yml` are data files too.

## A staged starting point

What was proposed before the design. Taken: stage 5 whole, and of stage 1
the written scope and the milestone's list as files. Not taken: the rest of
stage 1 and stages 2 and 3 ([harness.md](../harness.md#not-taken)); stage 4
stays with docs/testing.md "Measured figures".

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
