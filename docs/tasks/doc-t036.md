# DOC-T036 docs: Close the coordinator's gaps that the cold-start audit of PR #349 found (owner decision: it changes a skill)

Task detail for **DOC-T036** in [TODO.md](../../TODO.md), which keeps the ID,
title and checkbox. The coordinator's prompt of the cold-start audit
(BUILD-T033, 2026-12-23) found these in text that change did
not make. What DOC-T029 (PR #347) and DOC-T030 (PR #404) landed, and what TEST-T053 and
BUILD-T037 hold, is not repeated.

In the `coordinate-release` skill, unless another place is named:

- **Work in flight.** Without `gh` the skill starts nothing and does not name
  `STATUS_PULLS`; a session started and not yet showing a draft is counted
  nowhere, so a new coordinator can start its task again.
- **Stopped sessions.** An archived session whose draft says `not answered`
  is never taken over, one that stopped before its draft is never noticed,
  and "does not answer" has no time limit.
- **Merge reports.** "From the commit the last report named" names a commit
  no file holds, so a new coordinator may never tell the owner what was
  decided without asking.
- **Never together.** "The same file under `changes`", read literally, makes
  nearly every pair of tasks wait on `TODO.md` or `tests/cases.json`.
- **Run alone.** DOC-T034 moves the anchors of AGENTS.md, and only its
  document says it lands best with few pull requests open.
- **Order.** How the plan's order, priority and "waited for" rank is not said,
  nor which model a "Decide whether" task gets before it has a scope.
- **The release gate.** The release task is taken when the exit criteria
  hold, and one criterion needs steps that task itself adds.
- **After the release's pull request.** Its merge removes the release task, so
  section 1 finds no open milestone and says "the owner owes the tag", while
  steps 4 and 5 of the [release checklist](../release.md#release-checklist),
  the macOS and the fuzz run on that commit, may not have run. Have section 1
  see both pass before the tag is asked for (cold-start audit of PR #404).
- **Starting a session.** Section 3 gives the line, the model and the effort,
  and not the tool that starts it, the environment, the permission mode or what
  to do where the model or the effort cannot be set (the same audit; the tool,
  the audit of PR #407).
- **Hidden owner questions.** `make status` prints a task that waits for the
  owner and for another task under the other task alone, as it did LIMIT-T025
  and TEST-T046, so its question surfaces late (cold-start audit of PR #416).
- **One worker for the LIMIT chain.** The skill says one session a task, and
  the release task's document that one session holds that chain; `make status`
  lists its tasks as ready beside each other (the same audit).
- **Checks no test makes.** A follow-up with no milestone line passes, and
  nothing says whether the coordinator's milestone pull requests are reviewed.

## Found by the audit of PR #407

The coordinator's prompt ran again on 2026-12-24 for
BUILD-T054. In text that change did not make:

- **Answers not yet built.** [harness-history.md](../harness-history.md#answered-not-yet-on-main)
  lists owner answers whose rule no skill or AGENTS.md holds yet, and nothing
  says whether they bind before their task lands.
- **What the release document holds.** The skill, section 2, says no list of
  tasks and no count. [build-t027.md](build-t027.md) has both, and counts in it
  are stale.
- **"Picking it up".** That section of
  [harness-history.md](../harness-history.md#picking-it-up) speaks to a
  coordinator, and neither the skill nor AGENTS.md "Start here" sends one there.
