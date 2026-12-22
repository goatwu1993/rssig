# BUILD-T033 build: Add `make pr-check`, the checks of a PR's commit and description to run before each push

Task detail for **BUILD-T033** in [TODO.md](../../TODO.md), which keeps the ID,
title and checkbox. From [DOC-T026](doc-t026.md), the study of the review
ledgers of the 75 PRs merged from #260 to #336; the PR counts are keyword
matches over the ledgers.

One script behind a `make` target, run before each push, for what a review
round otherwise finds by reading:

| Class | PRs | Check |
|---|---|---|
| more than one commit on main | | `git rev-list --count origin/main..HEAD` prints 1 |
| a branch that main has moved past | | `origin/main`, fetched, is an ancestor of the head (the session of PR #338 pushed once without noticing that main had moved) |
| the title's or the subject's form | 15 | the subject is `<type>(<scope>): <TASK-ID> <description>` with a scope of `scopes.yml`, or the form without scope and ID that the pr-maintenance skill allows a PR of no task, and the PR's title equals it |
| a commit-message line that starts with `#` | | none does |
| a stale verdict report | 16 | the report in the description names a head, and no verification code changed between that head and the current one (the review-loop skill's step 6 runs it again only then); `scripts/verdict-report.sh` prints the base only today |
| a test the commit message names that the tree lacks | | each is a `fn` in the tree |
| a count in the commit message or description that the tree does not bear out | 11 | each "N tests", "N cases" or "N fixtures" is counted again, or none is written |

Two more points for the PR that takes the task:

- `tests/repository/tasks.rs` wants "finished in PR #<n>" in a finished
  task's document before the PR has a number, so a first push fails and a
  second is needed (reported by the session of PR #334). Let the test take
  a placeholder, which this script refuses once the PR exists.
- Naming the target in the pr-maintenance skill changes a skill, so that PR
  asks the owner first.
