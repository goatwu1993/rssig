# DOC-T049 docs: Close the gaps the cold-start audit of PR #382 found outside its change (owner decision: some items change AGENTS.md or what a skill asks)

Task detail for **DOC-T049** in [TODO.md](../../TODO.md), which keeps the ID,
title and checkbox. Both prompts of the
[cold-start audit](../../.claude/skills/coordinate-release/cold-start.md) ran
on 2026-12-23 for DOC-T042; these gaps are in text that change
did not make.

"What the check of a rebase does not see" is from its review; DOC-T060
replaced the check it was written for, and what still holds is left.

Each item gives the place, what two sessions would do differently and the
smallest change. The session that takes this judges each by AGENTS.md,
"Ask the owner first": one marked **ask** changes AGENTS.md, who decides, the
review or what merges, and waits for the owner; the others do not, unless the
wording chosen makes them more.

## Coordinating

- **What `make status` hides.** `scripts/status.sh`. A task that waits for
  another and for the owner (LIMIT-T025, LIMIT-T040, TEST-T046) is listed
  under the open task alone, so one coordinator asks early and another finds
  the question when the first task lands. Mark the owner's ones in that list.
- **Drafts and working places.** The coordinate-release skill, section 3,
  counts three sessions at work: one coordinator counts a draft whose
  session is waiting for a review or for CI, another does not. Say which.

## Taking a task

- **The triage lists.** The take-task skill, section 5. No workflow runs
  `make pkits`, and `make limbo` runs for its own paths only, so a task that
  `pkits/triaged.txt` or `limbo/triaged.txt` names can merge with a stale
  triage. Say that such a task runs that harness. (Running PKITS in CI is
  BUILD-T019's.)
- **Decided or Observed.** AGENTS.md, "Ask the owner first", and the
  owner-question skill, section 4. After an answer, or when the references
  agree, one session marks an Observed entry Decided and another leaves it;
  the first may also break an index that lists Decided entries first. Say
  when an entry is promoted and what happens to its place. **Ask** where it
  changes AGENTS.md.
- **A release task's rules for its tasks.** That ALG-T011 moves no verdict is
  said in [build-t027.md](build-t027.md) alone, which nothing tells a session
  that takes ALG-T011 to read. Have section 1 of the take-task skill search
  the release task's document for the ID.
- **Giving a claim up.** The take-task skill says how a claim starts and how
  it is taken over, not how a session that is blocked lets go: one closes the
  draft, another leaves it holding the task. Say to close it with the reason,
  or to keep it and mark its form.
- **Main edits the claimed task's entry.** One session keeps main's new lines
  in an entry it is about to remove, another drops them. Say in the
  pr-maintenance skill, "One commit", that each such line is done, or moved to
  the scope, a decision entry or a new task, and that a new "Waits for" stops
  the work.
- **An answer that keeps today's behavior.** The owner-question skill, section
  4, has it go "into the rule's entry". Where no
  entry holds the rule, one session adds an entry and another writes a note.
  Say to add one, in the index "Which index" gives.
- **LIMIT-T040's figures.** Its entry states 448 and 28,672 checks and names
  no command that prints them, so a session cannot measure again as the entry
  asks. Name the command, or say that the harness has to be written.
- **A follow-up's class and priority** (cold-start run of PR #412). No text
  says what class a task takes when a new finding is folded into it or its
  entry holds several items, that review-loop's "track it as a task" adds a
  milestone line, or how P0 to P3 is picked; and "a task in no milestone adds
  none" lets a wrong accept found there block nothing. Say each. **Ask** where
  it changes what blocks a release. From the last review round of PR #412, on
  the class rule, now in the coordinate-release skill, section 4:
  - an entry that only asks whether a verdict is wrong (CMS-T018, or an
    owner-decision task such as PATH-T076 or PATH-T077) gets no class from
    "names a file rssig wrongly accepts or rejects": say which it takes. **Ask**;
  - "a new member alone is none" does not say whether "new" means new to the
    schema or to that file's result (POLICY-T008, CRL-T017);

## Rules two texts give differently

- **Which pull request `owner, PR #N` names.** The owner-question skill,
  section 4, and docs/decisions.md, "Entry format". When an answer was recorded
  in another pull request than the one that builds it, one session names the
  first, another its own. Say which, and that a description may cite the pull
  request that recorded the answer for the question's text. Found by the
  cold-start audit of PR #411.
- **A check dropped outside the workflows.** AGENTS.md, "Ask the owner first",
  asks first about a change to `.github/workflows/` that makes a check do less.
  CI runs many checks through the Makefile and `scripts/`, where dropping a
  pass of `make lint` has the same effect and is the agent's. Ask whether the
  rule covers them too, and other code a job runs: a local action, a download
  in a `run:` step, or another version of a tool that `taiki-e/install-action` installs; and
  whether it covers a trigger other than `pull_request_target` that an outsider
  can cause, such as a finished run of another workflow or an issue comment.
  **Ask.** Found in the review of PR #404.

## What the check of a rebase does not see

[testing.md](../testing.md#after-a-rebase) says so. For each: have
`scripts/pr-check.sh` print it, with its test, or show that the session's
reading is enough.

- **An old head that was never pushed.** `PR_CHECK_REBASED_FROM` may name a
  commit amended here since the last push, whose changes nobody reviewed. A
  comparison with the remote's head works before the push of the rebase, and
  not in a later check of the same rebase.
- **A number that is not renumbered**, in a file that git merged by itself. One
  written in another form than the whole ID (`T012`, `CRL-T011/012`), one that a
  renumbering without the script missed, or one written by a commit that takes
  no task of that number while main takes it, stays as it is.
- **The caller's git and tools.** A merge attribute of the tree or of
  `.git/info/attributes` is taken for git's own merge, and another `git` or `sed` first
  in `PATH` is believed when it exits as a good one would.

## Found by the audit and held elsewhere

Not to be done here:

| Gap | Held by |
|---|---|
| a session with no draft yet is invisible; `STATUS_PULLS` is not named | DOC-T036 |
| the commit the last merge report named is stored nowhere | DOC-T036 |
| no time limit for a stopped session, nor notice of one that stopped before its draft | DOC-T036 |
| How priority and the printed order rank; the model before a scope exists | DOC-T036 |
| who reviews the coordinator's milestone pull request; a follow-up with no milestone line | DOC-T036 |
| the exit criterion whose step the checklist lacks | BUILD-T027, DOC-T036 |
| tags that docs/release.md names and nobody pushed | BUILD-T037 |
| whether a title copies the entry's | DOC-T033 |
| the level of `/code-review`; the wait for CI outlives a shell call | DOC-T037 |
