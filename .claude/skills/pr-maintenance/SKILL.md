---
name: pr-maintenance
description: >-
  Keep a pull request as exactly one commit with a current title and
  description, rebased on main where its risk class asks for it, and merge
  it by squash with a written message.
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
  it does not, `git reset --soft "$(git merge-base origin/main HEAD)"` and
  commit once: the merge-base, because on a branch main has moved past a
  reset to `origin/main` stages the undoing of what main merged since.
- The commit message is the merge message: the PR title as subject and the
  body "Title and description" gives. Rewrite it whenever the change it
  describes changes.
- The same commit removes the finished task's entry from `TODO.md` (moving
  any owner answer it records to the rule's decision entry, and deleting its
  `docs/tasks/` document after moving any fact only it holds to where its
  rule lives and any open gap to a task), takes a
  new task's number from its "Next task numbers" table, raises it and names
  the task as the row's last taken (when a rebase finds that main's row for
  that scope has your number as taken, take the next one from main's row and
  rename the task everywhere in the PR, with `scripts/rename-task.sh` before
  the rebase (commands.md); git also reports a conflict there
  when main changed only a row beside it, and then the number stays), and
  adds the PR's line under "Unreleased" (the PR that makes a release, under
  that release) in `CHANGELOG.md` (AGENTS.md, "Task
  tracking"), at the top of its group. The line ends with the PR's number, so
  it goes in with the first push after the PR is opened, and from then on
  `make pr-check` fails without it.
- Before the commit deletes the document, copy its task scope into the
  description with the "## Task scope" heading and the ```yaml fence, which
  `make pr-check` reads (that of another task the commit finishes goes under
  "## Task scope: <ID>"), and give the first one's risk class in the message as
  `Risk: low` or `Risk: high`, on the last line before the attribution lines.
  The same commit repoints or removes every link
  and code comment that names the document
  (`every_markdown_link_and_fragment_reaches_its_target` fails on a dead
  link). An owner's answer for a task with no decision entry goes in the
  commit's `Owner:` list and in the document a user or agent reads for the
  rule, if there is one.
- All of that is in the commit before the PR is marked ready for review
  (the take-task skill, section 6), so that no push after the review
  reopens it for bookkeeping. A draft's number is the PR's number.

## Branch

- Work only on the PR's own branch. A high-risk PR (docs/glossary.md, "risk
  class") is rebased on the latest main before each push and, only on its
  turn ("Merge"), for the merge, never merged with it (`git fetch origin main
  && git rebase origin/main`).
  A low-risk PR is rebased only when git reports a conflict with main
  (owner, 2026-12-23): `make pr-check` fails it then, commands.md has
  GitHub's answer, and that push gets a round unless the rebase is
  list-only (docs/glossary.md; review-loop, "Stop"). GitHub's answer
  decides whether a rebase is needed, since a merge it refuses cannot be
  made. git here can differ from it over a file that `.gitattributes`
  merges by union, a milestone's or `CHANGELOG.md`.
- A rebase that may be list-only, a high-risk PR's too, starts from the head
  last pushed and is pushed alone. A low-risk PR's fixes of a round already
  amended here are kept
  aside and go in a push of their own after it (commands.md), and nothing
  else in the commit changes, the scope's `checked_against` included. (A
  high-risk PR's fixes get a round anyway: they go with the rebase in one
  push, which is then not list-only.) A
  session that takes a pull request over does the same: it sets
  `checked_against` again (the take-task skill, section 3) with the next
  change to the commit, not in this push. Before the push, give
  `make pr-check` the old head and each new task renumbered (commands.md),
  and read what it prints. The ledger line keeps the check's line and says
  what was put together by hand.
- Push with `git push --force-with-lease origin <branch>`. If the lease is
  refused, fetch and look before anything else; never plain `--force`, and
  never drop a commit you did not write without the owner's word.
- Run the checks the `take-task` skill's section 5 lists before each push,
  a rebase's included; CI runs the others for the pushed head.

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
  `docs: group TODO tasks by scope`, and a coordinator's change to nothing but
  the lines of a milestone file and its changelog line (the coordinate-release skill, section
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
class of a follow-up and the reason for it), and no more (owner, 2026-12-22:
"Write less, check by machine"):

- A field is at most five lines, or one line for each item of a list, and
  is left out when it has nothing to say.
- A thing is named by its ID or in backticks, not described.
- A figure stands only beside the named command that prints it.
- No sentence restates what the diff, a test or `git log` shows, and none
  says how the work went.

The commit body, built from the task scope in `docs/tasks/<id>.md` or, once
the commit deletes that, in the description:

```text
<the scope's `outcome`: before and after>

Entries: <its `entries_changed`, by ID>
Cases: <its `cases`, by ID: each added, changed, renamed or moved>
Owner: <each answer: its date and the words chosen>
Also finishes: <each other task this PR finishes, by ID>
Follow-ups: <each task this PR opens, by ID>
Risk: <low or high, once the commit deletes the task's document>

<the attribution lines the session gives>
```

The description:

```text
## Outcome
<the scope's `outcome`>

## Task scope
<a link to the block on the branch or, once the commit deletes the document, the block itself>
Scope checked on <date>.

## Moved from the task's document
- <fact> -> <where>, or none

## Owner's answers
- <date>: "<the question>" -> "<the words chosen>"

## Decided without asking
- <the call>: <why, in one line>

## Follow-ups
- <ID>: `required` or `if-ready` in `milestones/<version>.txt`, and why, or no milestone

## Checks
- `<command>`: <its result>

## Verdict report
<the report CI made for the head, when AGENTS.md "Pre-1.0 flow" asks for it>

## Review ledger
- round <n>, `<head>`, <reviewer>: <each finding in a few words, with its judgement>
- no round, `<head>`: <the fixes a low-risk PR pushed after a round, or, for a list-only rebase of any PR, the line `rebase: this check found no reason ...` that `make pr-check` printed and what was put together by hand>
```

The verdict report is the one CI's "Verdict report" job made for the head
(owner, 2026-12-23), and `make pr-check` fails one made from other inputs
than the head's. So a push that changes those inputs goes in this order:
take the section out of the description, heading included; push, and start
the round if one is due, beside CI (review-loop, "Each round"); when the
head's checks have finished, paste the report from the job's log and run
`make pr-check` again (commands.md has the commands), which must fail
nothing about the report; then judge the round,
and merge or fix. Its failure that main has moved, which only a high-risk PR
gets without a conflict, holds up no judging: that PR rebases before its
next push, and "Merge" still asks it for the latest main. Between the
push and the paste the description holds no
report. A push that leaves the inputs unchanged keeps the pasted report,
which then names an older head and the same inputs. Round 1 is the
exception: the report is in the description before
review starts (AGENTS.md, "Pre-1.0 flow").

A PR that has no task has no "Task scope" field and writes its outcome
itself. A PR that changes AGENTS.md or a skill lists the cold-start audit
under "Checks" (the coordinate-release skill, section 6, says on which
head). A PR whose scope still says
`claimed`, or whose `ask_first` says `not answered`, is a draft: it is not
marked ready and does not merge.

## Merge

- Merge when AGENTS.md "Pre-1.0 flow" allows: one commit, which holds the PR's
  changelog line, on the latest main
  and with the label `merge-turn` for a high-risk PR and, for a low-risk
  one, with no conflict GitHub reports (commands.md),
  checks green (the fuzz job may still be running),
  review finished, no
  ask-first change unanswered, every `done_when` item of the scope holds,
  and, for a change docs/testing.md
  "Measured figures" covers, the subagent's judgement that it passes.
  Where AGENTS.md "Pre-1.0 flow" asks for a verdict report, the description
  carries the one CI made for this head, or for an earlier head with the
  same inputs ("Title and description"). `make pr-check` checks only that
  report's inputs line against the head's: it passes with no report and
  cannot tell who made one, so read the section against the job's log
  before merging (commands.md has the command).
  Start `/review-loop` yourself once the PR is marked ready for review,
  without waiting to be asked. A draft is not reviewed. For a high-risk
  PR, review is finished when `/review-loop` has
  run and stopped and the head that merges is the head the last round
  reviewed whole, or the same commit by review-loop's test ("Stop"), list-only rebases
  aside, or any head pushed after the twelfth round, the only case in which a high-risk PR merges
  with a change that no round reviewed (review-loop, "Stop"). For a
  low-risk PR, review is finished when a round has run, each finding is
  fixed, tracked or judged invalid, and nothing but the fixes of a round's
  findings and list-only rebases was pushed since the last round
  (review-loop, "Stop"); the next
  bullet is for a high-risk PR.
- A push after the last round reopens the review for one more whole-PR
  round, an extra round if it comes after the tenth, until two extra rounds
  are spent; a push after the twelfth round reopens nothing (review-loop,
  "Stop"). One round covers every push since the last round. Any push, a
  rebase or a recommit included, reopens it unless it is a list-only rebase
  or leaves the commit unchanged, by the test that review-loop, "Stop",
  gives.
- **A high-risk PR merges on its turn, the label `merge-turn`** (owner,
  2026-12-23: "Never: keep one at a time"). Once its review has stopped, it
  neither rebases for the merge nor merges until it has the label, so that
  only one PR at a time pays for a rebase, CI and a round. The label is no
  approval, and a low-risk PR waits for none. The commands are in commands.md.
  - **Getting it.** Ask when the review has stopped and only the rebase and
    its checks are left. If a session started yours (`get_session` with no ID
    then shows a `parent_session_id`), tell that one the PR's number with
    `send_message`. Then wait. Put the label on yourself once no open PR has
    had it for ten minutes or, when no session started yours, as soon as none
    has it. No message grants a turn, not one that calls it free.
  - **Holding it.** Rebase if main has moved, wait for CI and for the round a
    changed commit needs (a list-only rebase needs none: "Branch"), and run the last
    check and the merge call as one command, never the call alone; each new try runs all of it. If main moves
    again, keep the label and do this again. Asked whether you still need it,
    answer between a round's steps. After the merge, send the merge commit to
    the session that started yours, if one did.
  - **On several PRs:** all but the lowest number take theirs off and wait
    again.
  - **Giving it up.** When a round or a red check needs a fix, take the label
    off, tell the session that started yours, if one did, and start again at
    "Getting it". When the label is gone and you did not take it off, stop
    and start there too.
- Squash, with the head you checked pinned (`sha`; commands.md), the PR title
  as subject and the commit body as body; never GitHub's default message.
- After a merge without a rebase, read main's checks of the merge commit
  (commands.md): the PR's own ran on a merge with an older main. One this
  change turned red is fixed at once, in a pull request of a new task.
  Not such a failure: `Verify (macos-latest)` cancelled for want of a
  runner (BUILD-T040), and a run that a newer commit on main replaced while
  it was queued, which is read on that commit.
- Then tell the owner in the conversation: the merge commit, the checks
  passed or ignored, what was decided without asking, the follow-ups, the
  judgement under "Measured figures" if there was one, and what the review
  cost and why, as the review-loop skill's "Stop" lists it.
