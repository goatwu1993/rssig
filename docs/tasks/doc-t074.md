# DOC-T074 docs: Close the gaps the cold-start audit before 0.5.0 found

Task detail for **DOC-T074**. The audit ran on 7d93a09e, 2026-12-31.
The release gate, the steps after the release's pull request and the order of tasks are held by DOC-T036: the session
that takes either task settles these points for both.

## Task form

```yaml
goal: The skills answer each question below, so a new coordinator and a new session act alike.
facts:
  - fact: "144 open tasks have a line in the released `milestones/0.4.0.txt`"
    source: "`make status` for 0.4.0"
    reason: a follow-up's line can land there, where no plain `make status` shows it
  - fact: "`make status` exits 1 with no milestone open"
    source: "`scripts/status.sh`"
    reason: a session taking a task cannot tell that it is harmless
change:
  - "take-task 6 and coordinate-release 2: only a milestone whose release task is open takes lines, and the test of waits skips the others"
  - "coordinate-release 5: what stops before the release task merges, and that the coordinator then does the checklist's steps 3 to 5 and asks the owner to approve the runs and to merge"
  - "coordinate-release 4: how a merge reaches the coordinator, and what wakes one that is idle"
  - "coordinate-release 2 and 3: whether the release document holds an order of tasks"
  - "coordinate-release 2: whether the owner confirms the list before its pull request merges"
  - "cold-start.md: name in one line a gap an open task holds; with no milestone open, count the last"
  - "take-task 4: the exception of a task that is split after its owner's answers; and 1: the exit of `make status`"
done_when:
  - each item above is answered in the file it names, or left with its reason
ask:
  - Each item that changes who decides, the review or what merges, once its words are written.
waits_for: []
```
