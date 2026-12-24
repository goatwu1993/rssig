# DOC-T045 docs: Notice a high-risk pull request that merged onto a main its head did not hold

Task detail for **DOC-T045** in [TODO.md](../../TODO.md), which keeps the ID,
title and checkbox. Opened by [DOC-T043](doc-t043.md).

## The gap

A high-risk pull request merges on the latest main (the `pr-maintenance`
skill, "Merge"). A session checks that, then merges. The merge call pins the
head (`sha`, [commands](../../.claude/skills/pr-maintenance/commands.md)) and
names nothing of the base, so a commit that lands between the two is not seen.

On 2026-12-23 PR #372 merged at 13:22:48Z and PR #367 at 13:23:04Z. The head
of #367, `5e585cc`, did not hold #372's commit `c438d7c`, the parent of
#367's merge commit `0965a48`. The coordinating session found it afterwards
and reports that `make quick` passed on the merged main.

## What GitHub offers

From [About protected
branches](https://github.com/github/docs/blob/736ba06071b5d2c8f5fb6e1309cf69c1947bb98e/content/repositories/configuring-branches-and-merges-in-your-repository/managing-protected-branches/about-protected-branches.md)
(github/docs at `736ba06`, read 2026-12-23):

- With "Require branches to be up to date before merging", "The branch
  **must** be up to date with the base branch before merging." It is part of
  "Require status checks before merging".
- "By default, the restrictions of a branch protection rule don't apply to
  people with admin permissions to the repository or custom roles with the
  "bypass branch protections" permission."

On 2026-12-23 `main` had no protection
(`gh api repos/goatwu1993/rssig/branches/main --jq .protected` printed
`false`).

## Two ways

- **Notice it, the task as titled.** After a high-risk merge, test
  `git merge-base --is-ancestor <merge>^ <head>`. When it fails, read main's
  checks of the merge commit, as after a low-risk merge. It adds a check to a
  skill.
- **Prevent it.** The setting above, applied to whoever merges, admins
  included. It is the owner's repository setting, and it would also hold back
  a low-risk pull request that AGENTS.md lets merge without a rebase.

The first needs no setting, so the task is not marked for the owner.

On 2026-12-23 the owner kept the rule that every high-risk pull request merges
from the latest main. [Turns](../harness-history.md#14-a-high-risk-pull-request-merges-on-its-turn-a-label-2026-12-24) order those merges; this task
notices one that missed the latest main.
