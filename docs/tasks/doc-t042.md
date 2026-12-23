# DOC-T042 docs: Say whether a low-risk pull request's rebase for a conflict needs a review round

Record of **DOC-T042**, finished in PR #382.

The owner, in a selection prompt on 2026-12-23, was asked:

> DOC-T042: after PR #367, a low-risk pull request (documents, tests) gets 1
> review round. If it then conflicts with main, it is rebased and gets 1 more
> round. Your 2026-12-23 answer did not cover this. In 75 past PRs of all
> risks, 12 rounds ran only because of a rebase; 11 found no defect (some had
> no conflict, and would not happen now). Common conflicts: changelog,
> task-number table, a task number taken first. Keep the extra round?

The owner chose "Skip list-only conflicts (Recommended)", whose description
read: "Faster: no round if only the changelog, task-number table or release
task list conflicted, or a new task was renumbered. Other conflicts get 1
round. Pro: skips the common cases. Con: the session judges; a lost list line
or missed rename could merge unread. Changes AGENTS.md and 2 skills." Not
chosen: "Always one round" ("No change. Pro: one simple rule; every hand
merge is read. Con: a round even when only a list line conflicted.") and
"Never a round" ("Fastest: only CI and the PR check script. Pro: nothing to
judge; fits your 'one review round'. Con: a wrongly merged sentence or a
dropped test line reaches main unread. Changes AGENTS.md and 2 skills.").

## Task scope

```yaml
outcome: >-
  A low-risk pull request's rebase for a conflict gets no review round when
  only the lists the owner named were put together by hand, with or without
  the renumbering of a new task: the session judges it after reading them,
  and `make pr-check` can add a round but never free one. Before, every such
  rebase got a round.
changelog: none
changes:
  - "AGENTS.md, \"Pre-1.0 flow\", item 3: the exception, in the owner's words
    for the lists"
  - "`docs/glossary.md`: a row for the list-only rebase; the \"review round\"
    row names it"
  - "`.claude/skills/review-loop/SKILL.md`: \"Stop\" (the exception, what
    the session must find and read, and that the check is a veto); \"Each round\" step 2
    (which class rebases before its next push)"
  - "`.claude/skills/pr-maintenance/SKILL.md`: \"One commit\" (when a
    conflict on the number table means main took the number), \"Branch\" (how
    such a rebase is made and pushed, by a session that takes over too), \"Title and description\"
    (which class rebases before its next push; the ledger line), \"Merge\"
    (when a low-risk review is finished)"
  - "`.claude/skills/pr-maintenance/commands.md`: the commands for the
    rebase, its check and the fixes brought back after it, and to read a
    pull request's number and description"
  - "`scripts/pr-check.sh`: with `PR_CHECK_REBASED_FROM`, and
    `PR_CHECK_RENUMBERED` for new tasks renumbered, it has git merge the old
    commit once more and prints each reason for a round, or that it found
    none and what was put together by hand in the lists"
  - "`tests/repository/pr_check.rs`: a repository with each list, and the
    tests `done_when` names"
  - "`docs/testing.md`: \"Checks before a push\", a section on the check; the
    row of the repository checks"
  - "`docs/harness.md`: the answer, beside the two of DOC-T040; the version, 9"
  - "`docs/harness-history.md`: the section of version 9; this task's row
    leaves \"Answered, not yet on main\""
  - "TODO.md: the entry leaves; DOC-T049 enters, with
    `docs/tasks/doc-t049.md` (new) and its line in `milestones/0.4.0.txt`, for
    what the cold-start audit found outside this change, what the check does
    not see and the glossary's rows of three cells"
  - "`docs/tasks/doc-t037.md`: the gap that commands.md now closes leaves"
  - "`docs/tasks/doc-t042.md` (new): this record"
must_not_change:
  - "any verdict, any JSON a result carries, anything under `engine/` or
    `src/`, any case or fixture"
  - "for a high-risk pull request: every rule of its review, its rebases and
    its merge"
  - "for a low-risk pull request: its one round, a round for any conflict
    outside the lists the owner named, a renumbering beside it or not, and a
    round for any other change but the renumbering of a new task"
  - "`docs/tasks/doc-t034.md`: its copy of item 3 stays as it is, since its
    \"Order of work\" first carries AGENTS.md's later changes into it"
  - "what `make pr-check` fails or cannot check, and its exit codes, when
    neither new variable is set"
  - "items 1, 2 and 4 of AGENTS.md \"Pre-1.0 flow\", and the rest of item 3"
entries_read: []
entries_changed: []
cases: []
done_when:
  - "the script never prints that a rebase is list-only or that no round is
    due, and no text of this change says that it decides so"
  - "a rebase that put together nothing but the changelog, the number table
    or a milestone by hand gives no reason, a renumbered task's own entry
    beside main's included (`a_changelog_conflict_alone_gives_no_reason`,
    `the_number_table_and_the_milestone_are_lists`,
    `a_renumbered_task_gives_no_reason`)"
  - "each reason that the table of docs/testing.md, \"The check of a
    list-only rebase\", lists is given by the tests the table names"
  - "with no reason the script prints the lists from git's own merge to the
    head (`what_was_put_together_by_hand_is_printed`)"
  - "a setting, an attribute or a variable of the caller's git hides no
    conflict (`the_callers_git_does_not_decide_the_merge`)"
  - "a git or a tool that fails, or a temporary directory that takes no file,
    is a reason (`a_tool_that_fails_gives_a_reason`)"
  - "with no conflict the script says so and that this rule does not apply
    (`a_rebase_the_check_is_not_for_gives_no_verdict`)"
  - "the check writes nothing to the repository
    (`the_repository_gets_no_object`)"
  - "a reason is itself no failure and changes no exit code, and a failure
    or a check that could not run is a reason
    (`a_rebase_beside_a_failure_gives_a_reason`)"
  - "each rule the task adds to `scripts/pr-check.sh` is broken in turn and
    one of these tests fails"
  - "no sentence of AGENTS.md, the skills, `docs/glossary.md`,
    `docs/harness.md` or `docs/testing.md` that `grep -n -i rebase` lists
    says that a low-risk pull request rebases without a conflict"
  - "the tests of what changed pass, and CI's checks of the head are green"
ask_first: >-
  answered 2026-12-23: "Keep the extra round?" The owner chose "Skip
  list-only conflicts (Recommended)"; both in full above this block.
depends_on: []
touches: [BUILD-T034, BUILD-T039, DOC-T025, DOC-T034, DOC-T037, DOC-T039, DOC-T043, DOC-T044, DOC-T046, DOC-T048]
review: "sonnet: AGENTS.md, two skills, a checking script and its tests; nothing under engine/src or src, no case, fixture or entry"
risk: "high: AGENTS.md, two skills and a checking script"
milestone: 0.4.0
checked_against: face5ae 2026-12-24
open_points: []
```
