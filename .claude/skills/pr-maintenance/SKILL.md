---
name: pr-maintenance
description: >-
  Keep a pull request as exactly one commit with a current title and
  description, rebased on main, and merge it by squash with a written message.
  Use whenever you commit to, push, rebase, describe or merge a PR branch.
---

AGENTS.md ("Pre-1.0 flow") and "Titles and merge messages" below set the rules; this skill
is how to keep them. The command for each GitHub step is in
[commands.md](commands.md).

## One commit

- A PR is one task and one commit, always. Fold every later change (a review
  fix, a rebase, a regenerated fixture) into it with `git commit --amend`;
  work that does not belong in it is another task with its own PR.
- Before every push, `git rev-list --count origin/main..HEAD` prints `1`. If
  it does not, `git reset --soft origin/main` and commit once.
- The commit message is the merge message: the PR title as subject and the
  body "Title and description" gives. Rewrite it whenever the change it
  describes changes.
- The same commit removes the finished task's entry from `TODO.md` (moving
  any owner answer it records to the rule's decision entry, and marking its
  `docs/tasks/` document a record, which keeps the owner's words, the task
  scope and what no diff or entry holds, such as research, and no account
  of how the work went), takes a
  new task's number from its "Next task numbers" table, raises it and names
  the task as the row's last taken (a conflict on that row after a rebase
  means main took the number first: take the next one from main's row and
  rename the task everywhere in the PR), and,
  for a change users can see, adds a line under "Unreleased" in
  `CHANGELOG.md` (AGENTS.md, "Task tracking").
- All of that is in the commit before the PR is marked ready for review
  (the take-task skill, section 6), so that no push after the review
  reopens it for bookkeeping. A draft's number is the PR's number.

## Branch

- Work only on the PR's own branch. Rebase on the latest main, never merge it
  in (`git fetch origin main && git rebase origin/main`), then run the checks
  again.
- Push with `git push --force-with-lease origin <branch>`. If the lease is
  refused, fetch and look before anything else; never plain `--force`, and
  never drop a commit you did not write without the owner's word.
- Run the checks the `take-task` skill's section 5 lists before each push.

## Titles and merge messages

A PR title is `<type>(<scope>): <TASK-ID> <description>`, for example
`feat(crl): CRL-T001 implement xxx` or
`fix(cms): CMS-T003 narrow single-instance attributes to RFC 5652`.

- **type**: `feat`, `fix`, `refactor`, `test`, `docs` or `build`, the type of
  the task's entry in `TODO.md`.
- **scope**: lowercase, from the closed list in [scopes.yml](../../../scopes.yml),
  chosen by the task's scope (an ID `CRL-T001` has scope `crl`). Always fill
  it, except for a generic or infrastructure PR that belongs to no task and
  no subject: a change to `AGENTS.md`, `TODO.md`, `scopes.yml`, or repository
  housekeeping that an agent makes on its own, such as
  `docs: group TODO tasks by scope`, and a coordinator's change to the
  lines of a milestone file alone (the coordinate-release skill, section
  4). Those carry neither scope nor task ID.
- **task ID**: first in the description, the exact `<SCOPE>-T<NNN>` from
  `TODO.md`. One PR is one task, so there is one ID. A PR with a scope but
  no task is a sign the work needs a task first.
- **description**: lowercase imperative, precise about what the PR changes,
  not the task's title copied or a label such as "fixes" or "updates".

When a PR is merged, the merge commit message is written, not generated:
squash merge, never a merge commit, and never GitHub's default list of
commits or the unedited PR template.

- The subject is the PR title as above, with the PR number GitHub appends.
- The body is the commit's own, in the form "Title and description" gives.

## Title and description

Update them in the same step as every push. The commit body and the
description hold the fields below and what another rule names (the
judgement of a figure, a reindex's mapping, "Taken over on <date>", the
reason a follow-up is `if-ready`), and no more (owner, 2026-12-22: "Write
less, check by machine"):

- A field is at most five lines, or one line for each item of a list, and
  is left out when it has nothing to say.
- A thing is named by its ID or in backticks, not described.
- A figure stands only beside the named command that prints it.
- No sentence restates what the diff, a test or `git log` shows, and none
  says how the work went.

The commit body, built from the task scope in `docs/tasks/<id>.md`:

```text
<the scope's `outcome`: before and after>

Entries: <its `entries_changed`, by ID>
Cases: <its `cases`, by ID: each added, changed, renamed or moved>
Owner: <each answer: its date and the words chosen>
Also finishes: <each other task this PR finishes, by ID>
Follow-ups: <each task this PR opens, by ID>

<the attribution lines the session gives>
```

The description:

```text
## Outcome
<the scope's `outcome`>

## Task scope
<a link to the block on the branch>. Scope checked on <date>.

## Owner's answers
- <date>: "<the question>" -> "<the words chosen>"

## Decided without asking
- <the call>: <why, in one line>

## Follow-ups
- <ID>: `required` or `if-ready` in `milestones/<version>.txt`, or no milestone

## Checks
- `<command>`: <its result>

## Verdict report
<the output of `make verdict-report`, when AGENTS.md "Pre-1.0 flow" asks for it>

## Review ledger
- round <n>, `<head>`, <reviewer>: <each finding in a few words, with its judgement>
```

A PR that has no task has no "Task scope" field and writes its outcome
itself. A PR that changes AGENTS.md or a skill lists the cold-start audit
under "Checks" (the coordinate-release skill, section 6, says on which
head). A PR whose scope still says
`claimed`, or whose `ask_first` says `not answered`, is a draft: it is not
marked ready and does not merge.

## Merge

- Merge when AGENTS.md "Pre-1.0 flow" allows: one commit on the latest main,
  checks green (the fuzz job may still be running), review finished, no
  ask-first change unanswered, every `done_when` item of the scope holds,
  and, for a change docs/testing.md
  "Measured figures" covers, the subagent's judgement that it passes.
  Review is finished when `/review-loop` has
  run and stopped and the head that merges is the head the last round
  reviewed whole, or the same commit by the test below, or any head pushed
  after the twelfth round, the only case that merges unreviewed
  (review-loop, "Stop"); start it yourself once the PR is marked ready for
  review, without waiting to be asked. A draft is not reviewed.
- A push after the last round reopens the review for one more whole-PR
  round, an extra round if it comes after the tenth, until two extra rounds
  are spent; a push after the twelfth round reopens nothing (review-loop,
  "Stop"). One round covers every push since the last round. Any push, a
  rebase or a recommit included, reopens it unless both hold:
  `git diff <reviewed-head>~ <reviewed-head> | git patch-id --verbatim` and
  the same for `HEAD` print the same non-empty ID, and
  `git log -1 --format=%B <head>` prints the same message for
  `<reviewed-head>` and `HEAD`.
- Squash, with the head you checked pinned (`sha`; commands.md), the PR title
  as subject and the commit body as body; never GitHub's default message.
- Then tell the owner in the conversation: the merge commit, the checks
  passed or ignored, what was decided without asking, the follow-ups, the
  judgement under "Measured figures" if there was one, and what the review
  cost and why, as the review-loop skill's "Stop" lists it.
