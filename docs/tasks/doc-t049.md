# DOC-T049 docs: Close the gaps the cold-start audit of PR #382 found outside its change (owner decision: some items change AGENTS.md or what a skill asks)

Task detail for **DOC-T049** in [TODO.md](../../TODO.md), which keeps the ID,
title and checkbox. Both prompts of the
[cold-start audit](../../.claude/skills/coordinate-release/cold-start.md) ran
on 2026-12-23 for DOC-T042; these gaps are in text that change
did not make.

"What the check of a list-only rebase does not see" is from its review: that
change added the check. "The glossary's tables" is from round 10 of the
review of PR #383.

Each item gives the place, what two sessions would do differently and the
smallest change. The session that takes this judges each by AGENTS.md,
"Pre-1.0 flow", items 1 and 2: one marked **ask** changes AGENTS.md, who
decides, the review rounds or what merges, and waits for the owner; the
others are skill upkeep unless the wording chosen makes them more.

## Coordinating

- **The order of tasks that edit AGENTS.md.** The coordinate-release skill,
  section 3. DOC-T025, DOC-T033 and DOC-T034 are all ready and all
  edit it: one session starts them together, another one by one. Say that
  they run one at a time, DOC-T034 last, since its proposed file is replaced
  whole.
- **What `make status` hides.** `scripts/status.sh`. A task that waits for
  another and for the owner (LIMIT-T025, LIMIT-T040, TEST-T046) is listed
  under the open task alone, so one coordinator asks early and another finds
  the question when the first task lands. Mark the owner's ones in that list.
- **Drafts and working places.** The coordinate-release skill, section 3,
  counts "three working sessions": one coordinator counts a draft whose
  session is waiting for a review or for CI, another does not. Say which.

## Taking a task

- **What `changes` must list.** `.claude/skills/take-task/scope.md`. One
  session copies the sites the task's document names, another searches. For
  PATH-T052 the document leaves out `docs/path-builder.md`,
  `docs/boundaries.md`, `docs/pkits.md`, `pkits/triaged.txt`, the unit test
  `nothing_but_extensions_may_follow_the_key`, the description of
  `root-unique-id.der` in the fixture manifest, and the sentence of
  PATH-T034's entry that names PATH-T052; PATH-017 has no signer case. Say to build the list from
  a search for the task's ID and the old rule's words.
- **The triage lists.** The take-task skill, section 5. No workflow runs
  `make pkits`, and `make limbo` runs for its own paths only, so a task that
  `pkits/triaged.txt` or `limbo/triaged.txt` names can merge with a stale
  triage. Say that such a task runs that harness. (Running PKITS in CI is
  BUILD-T019's.)
- **Decided or Observed.** AGENTS.md, "Pre-1.0 flow", item 2, and the
  owner-question skill, section 3. After an answer, or when the references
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
  or to keep it and mark the scope.
- **The link to a new task document.** The take-task skill, section 2, has the
  claim create `docs/tasks/<id>.md` and does not say to link it from the
  entry, which AGENTS.md, "Task tracking", asks. Add it to that step.
- **Main edits the claimed task's entry.** One session keeps main's new lines
  in an entry it is about to remove, another drops them. Say in the
  pr-maintenance skill, "One commit", that each such line is done, or moved to
  the scope, a decision entry or a new task, and that a new "Waits for" stops
  the work.
- **Open points at the merge.** The scope template has `open_points`, and
  nothing says whether a pull request may merge with one unsettled. Say that
  each ends as settled, a task or a stated limit of the scope. **Ask**: it
  adds a condition on what merges.
- **An answer that keeps today's behavior.** The owner-question skill, section
  3, has it written "into the decision entry where the rule lives". Where no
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
  the class rule in the take-task skill, section 6:
  - an entry that only asks whether a verdict is wrong (CMS-T018, or an
    owner-decision task such as PATH-T076 or PATH-T077) gets no class from
    "names a file rssig wrongly accepts or rejects": say which it takes. **Ask**;
  - "a new member alone is none" does not say whether "new" means new to the
    schema or to that file's result (POLICY-T008, CRL-T017);
  - write the rule as a list of four conditions: it is one sentence with a
    bracket inside a bracket.

## Rules two texts give differently

- **A reindex.** AGENTS.md, "Pinned expectations", rule 8, needs the owner's
  approval; "Pre-1.0 flow", item 2, makes a reindex the agent's and wins until
  1.0.0. One session asks, another does not. Point rule 8 at item 2. **Ask.**
- **A title without a task ID.** AGENTS.md, "Pre-1.0 flow", item 3, gives one
  form, with an ID; the pr-maintenance skill, "Titles and merge messages",
  allows a title with neither scope nor ID for housekeeping. Have item 3 name
  that exception. **Ask.** DOC-T033 edits the same rule.
- **The risk class of an acceptance entry's sources.** The glossary's "risk
  class" makes "a decision entry that pins acceptance" high. For an edit of
  its Sources alone one session writes high, another low; and for a pull
  request with a task `make pr-check` has no floor for a decision index, so
  nothing objects. Say which it is, and give the check that floor if it is
  high. **Ask** if it lowers a class.
- **The check's veto on a list-only rebase.** AGENTS.md, "Pre-1.0 flow", item
  3, frees such a rebase of a round and does not say that a reason from
  `make pr-check` means one; the glossary and the review-loop skill do. The
  section opens with "It wins over any stricter text below, in `docs/` or in a
  skill", and the veto is stricter than item 3 read alone. (For a high-risk
  pull request item 3 points to that skill's "Stop", which holds the veto:
  DOC-T060.) Say in item 3 that
  the check must give no reason for a round: it can only add one. **Ask.** A
  candidate for the owner, from review round 5, is that item 3's parenthesis
  reads "(the session judges, as the review-loop skill's "Stop" says;
  docs/glossary.md, "list-only rebase"; owner, 2026-12-23)", the form item 3
  already uses for the unchanged-commit test. The check's floor for another
  task's deleted document (PR #411) is stricter than item 3's list in the same
  way.
- **Which pull request `owner, PR #N` names.** The owner-question skill,
  section 3, and docs/decisions.md, "Entry format". When an answer was recorded
  in another pull request than the one that builds it, one session names the
  first, another its own. Say which, and that a description may cite the pull
  request that recorded the answer for the question's text. Found by the
  cold-start audit of PR #411.
- **A check dropped outside the workflows.** AGENTS.md, "Pre-1.0 flow", item 1,
  asks first about a change to `.github/workflows/` that makes a check do less.
  CI runs many checks through the Makefile and `scripts/`, where dropping a
  pass of `make lint` has the same effect and is the agent's. Ask whether the
  rule covers them too, and other code a job runs: a local action, a download
  in a `run:` step, or another version of a tool that `taiki-e/install-action` installs; and
  whether it covers a trigger other than `pull_request_target` that an outsider
  can cause, such as a finished run of another workflow or an issue comment.
  **Ask.** Found in the review of PR #404.

## The glossary's tables

- **Rows with a cell too many.** [glossary.md](../glossary.md). Four rows have
  three cells in a table of two columns, "Term" and "Meaning", and GitHub
  drops the third: "capability", "judged / not judged" and "harness's own
  reading" (PKITS) under "Specification and tests", and "harness version"
  under "Work". The lost cell says what the term is not to be confused with.
  Move its text into the second cell, and add a repository test that every
  table row of the page has as many cells as its header.

## What the check of a list-only rebase does not see

[testing.md](../testing.md#the-check-of-a-list-only-rebase) says so, and that
the session's reading and the repository tests stand behind it. For each:
have `scripts/pr-check.sh` give a reason, with its test, or show that the
reading is enough.

- **An old head that was never pushed.** `PR_CHECK_REBASED_FROM` may name a
  commit amended here since the last push, whose changes nobody reviewed. A
  comparison with the remote's head works before the push of the rebase, and
  not in a later check of the same rebase.
- **Where in a list an item stands.** A milestone line, a table row or, in a
  renumbering, a task entry of that scope that moved gives no reason: the items
  are compared as a set. So is the changelog, where another check of the script
  fails the pull request's own line under another group (DOC-T057).
- **Blank lines and a last newline.** More of the first under "Unreleased",
  or a list's file without the second, gives no reason.
- **The row of a renumbered task's scope.** It is not compared, so a title
  changed in it gives no reason; `tests/repository/tasks.rs` holds its form.
- **A number that is not renumbered.** One written in another form than the
  whole ID (`T012`, `CRL-T011/012`), or written by a commit that takes no task
  of that number while main takes it, stays as it is.
- **The caller's environment past git's settings.** Another `git`, `sed` or
  `awk` first in `PATH` is believed when it exits as a good one would.

## Found by the audit and held elsewhere

Not to be done here:

| Gap | Held by |
|---|---|
| one session holds the LIMIT chain | DOC-T039 |
| a session with no draft yet is invisible; `STATUS_PULLS` is not named | DOC-T036 |
| the commit the last merge report named is stored nowhere | DOC-T036 |
| no time limit for a stopped session, nor notice of one that stopped before its draft | DOC-T036 |
| "Never together" read literally; how priority and the printed order rank; the model before a scope exists | DOC-T036 |
| who reviews the coordinator's milestone pull request; a follow-up with no milestone line | DOC-T036 |
| the exit criterion whose step the checklist lacks | BUILD-T027, DOC-T036 |
| tags that docs/release.md names and nobody pushed | BUILD-T037 |
| the proposed AGENTS.md is a copy from before later changes | DOC-T034 |
| whether a title copies the entry's | DOC-T033 |
| the level of `/code-review`; the wait for CI outlives a shell call | DOC-T037 |
