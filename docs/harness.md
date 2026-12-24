# The harness

Version 18 of the harness; [its history](harness-history.md) has each one.
The number is whole. It rises when a change to AGENTS.md, a project skill or
a checking script ([glossary](glossary.md)) changes what a session does. The
pull request that makes the change raises it here and adds the version's
section to the history: a heading under "Versions",
`### <number>: <title> (<date>)`, placed last. After a rebase that finds the
number taken, it takes the next one. A pull request that was open when this
rule landed follows it too, in the push that rebases it onto the rule.

A change to a rule that another document holds, such as testing.md "Measured
figures" or the release checklist, raises none today, though AGENTS.md or a
skill sends a session there (DOC-T046 holds this open). A pull request that
builds an answer listed under the history's "Answered, not yet on main"
removes the row and says what it changed in its version's section, or in the
last one where it raises none, as a CI change may that asks nothing new of a
session. `tests/repository/harness.rs` fails when the version line and the
history's last version differ.

How work on rssig is kept, so that a session with no memory needs one line:
"Take <ID>" or "Coordinate the next release". The steps are in the skills
(AGENTS.md, "Start here") and the forms are checked by
`tests/repository/harness.rs` and `tests/repository/milestones.rs`. Besides
the rules above for the version and its history, this page holds only what
neither says: what each part is for. The owner's words that set it are in
[version 5 of the history](harness-history.md#5-a-task-scope-and-a-session-with-no-memory-2026-12-22-to-2026-12-23).

## Write less, check by machine

Review rounds found a wrong fact in text far more often than a defect in
the product ([version 4](harness-history.md#4-the-review-retrospective-2026-12-22)). The owner's
answer (2026-12-22) is the name of this section, and the reviewer still
reads everything. So:

- **A fact is written once**, where a test or a command reads it. What
  else needs it links to it or is built from it.
- **Text a person keeps has a fixed form with short fields**, and nothing
  beside them:

  | Text | Its form |
  |---|---|
  | a task's entry | [TODO.md](../TODO.md#prioritized-roadmap): ID, type, title, at most three lines |
  | a task's scope | [scope.md](../.claude/skills/take-task/scope.md), checked by `tests/repository/harness.rs` |
  | a commit body, a description | the pr-maintenance skill, "Title and description" |
  | a changelog line | the first lines of [CHANGELOG.md](../CHANGELOG.md), checked by `tests/repository/tasks.rs` |
  | a milestone's tasks | `milestones/<version>.txt`, checked by `tests/repository/milestones.rs` |
  | a count of progress | never written: `make status` |

- **A name is checked.** Where a document under `docs/` or a skill names
  AGENTS.md or [testing.md](testing.md) and quotes it directly after the
  name, or before it with "in" or "of", a test finds the words there. The
  names of code, tests and predicted differences that documents give are
  checked too ([testing](testing.md#repository-checks)).
- **A commit is checked.** `make pr-check` reads a commit and its
  description before each push
  ([Checks before a push](testing.md#checks-before-a-push)).

### What a test can hold, a test holds

The owner's rule for every document (2026-12-24,
[version 18](harness-history.md#18-a-test-holds-a-fact-and-the-document-names-the-test-2026-12-24)):

- **A test or a case holds** a behaviour (what is accepted, rejected, printed
  or counted), a form, a list and a number.
- **Short prose holds what no test can:** why a rule is so, the reference with
  its citation, the owner's answer with its date, what is deliberately not
  done, and how a user does something.
- **Of what a test holds, a document keeps three things:** the rule in one or
  two sentences, why it is so, and the names of the tests or cases. In a
  decision entry the names go by [its format](decisions.md#entry-format): it
  lists no case, each case names it.
- **To trim a document,** delete a sentence that only repeats what a test or
  case checks, and leave that test's name in its place. First break the
  behaviour and see the test fail, by hand or, for a repository check, with
  [`make break-conditions`](testing.md#breaking-each-condition-of-a-check).
  Where no test fails, write or strengthen one first: prose is not the fix. A
  pull request trims one index or one file. For a decision entry,
  [Length and shape](decisions.md#length-and-shape) says which tests it still
  names, what it keeps and when a task may stand in for a missing test.
- **It is no reason to delete** a reason, a citation, an owner's answer or the
  decision a pinned result names (AGENTS.md, "Pinned expectations").

## Risk decides the review, and CI runs the heavy checks

Every pull request had the full review loop on the latest main, and every
head ran the complete suite three times: in the session before the push, in
CI and in each review round. The owner's answers of 2026-12-23:

- **"Risk decides both."** A pull request's risk class
  ([glossary](glossary.md)) decides how much review it gets and whether it
  is rebased before it merges; the rule is item 3 of AGENTS.md's "Pre-1.0
  flow". The cost the owner accepted: a mistake a fix introduces in a
  document goes unreviewed, and main may briefly carry a stale sentence. A
  scope names the class, the reviewer confirms it, and `make pr-check`
  refuses a low one over a path that is high by itself.
- **"CI runs the heavy checks."** A session runs the quick checks before a
  push; CI runs the complete suite, `make lint` and the verdict report for
  the pushed head. A review round starts at the push, beside CI, and its
  reviewer reads CI's result before it reports. The cost: a failure the
  complete suite would have caught in the session costs a round trip
  through CI.
- **"Skip list-only conflicts."** Asked the same day whether a low-risk pull
  request's rebase for a conflict keeps its round
  (DOC-T042), the owner freed a **list-only rebase**
  ([glossary](glossary.md)). The cost accepted: "the session judges; a lost
  list line or missed rename could merge unread". `make pr-check` can add a
  round to such a rebase and never frees one.

## The task scope

The owner asked for a spec for each task, "so the reviewer know the scope".
The [glossary](glossary.md) keeps "spec" for the cases, so it is the **task
scope**: what one task changes, what it must not and when it is done, as a
YAML block in the task's document, written before any code.

- **The claim comes first** (owner, 2026-12-22: "Draft PR at once"). A
  draft pull request opened before anything else is the only sign that a
  task is held, so two sessions do not start the same one and the owner
  sees what is in flight.
- **The scope wins over the entry.** An entry is written when the task is
  opened and goes stale; the scope was checked against the tree later.
- **It bounds the review.** A finding in a line the pull request adds or
  changes, or inside `changes` or `done_when`, is fixed in it; a real
  defect in text it did not touch, outside them, is a new task.
- **Review starts at "ready"**, with the bookkeeping already in the commit,
  so no later push reopens the review for it.
- **Adoption is by task, with no migration.** A document without the block
  stays valid until its task is taken.

While the document stands, CI checks the block's form and references. Once it
is deleted, `make pr-check` checks what the description holds
([testing](testing.md#checks-before-a-push) says what it does not see), and CI
nothing. Whether a scope says the right thing is for the subagent that checks it
before the work and for the review.

## Milestones

A release's goal and exit criteria are prose in its release task's
document; its tasks are lines in `milestones/<version>.txt`, and done is
computed from `TODO.md`. The list of 0.4.0 was kept by hand in pull request
#296, which the file replaces (owner, 2026-12-22: "Close it; the file
replaces it").

## The cold-start audit

The test of the harness: a fresh subagent with a clean checkout is given
one line and reports each step the repository does not answer
([the prompts](../.claude/skills/coordinate-release/cold-start.md)). A run
is recorded in the description of the pull request it was run for, under
"Checks".

## Not taken

Generating `TODO.md` from one file a task, a changelog of one fragment a
change, and decision entries with checked fields were not taken when the task
scope was designed (DOC-T027). Each rewrites a file every open pull request
edits, so they waited for a milestone boundary and for evidence that the scope
and the milestone file were not enough. On 2026-12-23 the owner chose one
file a task (DOC-T044, not built) and did not choose decision entries as
files. [The history](harness-history.md#offered-and-not-taken) has what was
offered since.
