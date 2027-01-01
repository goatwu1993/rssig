---
name: pr-maintenance
description: >-
  Keep a pull request as exactly one commit whose title and description are
  current, rebase it when git reports a conflict or the checks fail on its
  merge with main, and merge it by squash with a written message. Use whenever
  you commit to, push, rebase, describe or merge a PR branch.
---

The command of each GitHub step: [commands.md](commands.md).

## One commit

1. One task, one pull request, one commit. Fold each change in with
   `git commit --amend`. Other work is another task.
2. `make pr-check` says more than one commit:
   `git reset --soft "$(git merge-base origin/main HEAD)"`, then commit once.
3. The same commit does the bookkeeping, before the pull request is ready:

| What | Where |
|---|---|
| the finished task's entry | out of `TODO.md`; its milestone line stays |
| its document | deleted; a fact only it holds goes to its rule's home, an open gap to a task, links are repointed |
| the owner's answer | the rule's decision entry; with no entry, the document a user reads for the rule |
| a new task | its number from [Next task numbers](../../../TODO.md#next-task-numbers), which the commit raises |
| the changelog | nothing: [the release](../../../docs/release.md#release-checklist) writes it |

Push with `git push --force-with-lease origin <branch>`. Lease refused: fetch
and look. Never drop a commit you did not write without the owner's word.

## Titles and merge messages

`<type>(<scope>): <TASK-ID> <description>`, such as
`fix(cms): CMS-T003 narrow single-instance attributes to RFC 5652`.

| Part | Is |
|---|---|
| type | `feat`, `fix`, `refactor`, `test`, `docs` or `build`: the entry's |
| scope | of [scopes.yml](../../../scopes.yml), the ID's |
| description | lowercase imperative, what the change does |

A change of no task (housekeeping, a milestone's lines) is
`docs: <description>`, with neither scope nor ID.

The commit's message is the merge's: the title, then

```text
<outcome: before and after, in one or two sentences>

Entries: <decision entries added or changed>
Cases: <cases added, changed, renamed or moved>
Renamed: <a reindex: a line `- <old> -> <new>` for each entry and case>
Owner: <date, and the words chosen>
Also finishes: <other task IDs>
Follow-ups: <task IDs this opens>

<the attribution lines the session gives>
```

- Leave out a field with nothing to say. Five lines, or a list.
- Name a thing by its ID or in backticks. A figure stands beside the command
  that prints it.
- Say neither what the diff shows nor how the work went.

## Description

Copy this form, fill each field, and send it with every push. A field with
nothing is `[]`; `verdict_moves` is then `none`.

````markdown
```yaml
task: CRL-T001
outcome: One sentence, what is true now and was not before.
changes:
  - path: engine/src/trust/
    what: the change there, or the entry's ID
must_not_change:
  - any other verdict, and any JSON a result carries
verdict_moves: none
owner_answers:
  - date: 2026-12-24
    question: the question as asked
    answer: the words the owner chose, whole
decided_without_asking:
  - what: the call
    why: its reason
follow_ups: [CRL-T002]
not_checked:
  - what did not run, and why
done_when:
  - item: a check someone else can run
    shown: the test or command that shows it
```

## Review ledger

| Round | Head | Reviewer | Found | Fixed or tracked |
|---|---|---|---|---|
| 1 | 0123abc | Opus, low | real: none; document nit: one false count | fixed |
| rebase | 0123abc to 1234abc | session | by hand: `TODO.md`, both rows kept | CI green |
| wording | 2345abc | session | two unclear sentences | CI green |

🤖 Generated with [Claude Code](https://claude.com/claude-code)
````

- `make pr-check` checks the form and says what to cut when it is over
  [a limit](../../../docs/harness.md#size-limits).
- `path` is a file, or a directory with its last slash.
- `task` is `none` for a change of no task.
- `verdict_moves` has an item a kind of move, as CI's report writes both:
  `- "accept-to-reject: crl-001-a, crl-001-b"`, in double quotes. `crl-012-*`
  stands for a family, never of `REJECT-TO-ACCEPT`.
- `covers: [crl-001-a, crl-012-*]`, a fourth part of an item of
  `owner_answers`: the newly accepted cases you say the answer covers. Each
  needs one; the reviewer checks the claim against the owner's words.
- A new or renamed option that loosens no check (main passes the file without
  it) has its cases in `covers` of a `decided_without_asking` item instead; the
  report has `exit 2 []` for main. An option that lets a file pass which main
  rejects goes to the owner.
- No list of checks: CI shows what ran. What it does not run and matters (a
  figure's judgement, `make break-conditions`) is the `shown` of a `done_when`
  item.
- `answer: not answered` and `shown: not yet` keep the pull request a draft.
- `shown: after merge, <task ID or check>` is for what only main can show.
- `make pr-check` exits 3: what it did not check goes to `not_checked`, and CI
  covers it before the merge.

## Rebase

Only when GitHub reports a conflict, or `scripts/merge-check.sh` fails. What
it found is fixed after step 3, as a change of its own, pushed with the
rebase and reviewed as any fix. What main fails by itself is not this pull
request's to fix: main is red, and the merge waits for its repair.

1. Main took your new task's number: `scripts/rename-task.sh <ID>` first.
2. `git fetch origin main && git rebase origin/main`.
3. `PR_CHECK_REBASED_FROM=<old head> make pr-check`; read the diff it prints
   whole. Only the solving of a conflict and a renumbered task may be there.
   Anything else is a change of its own.
4. Push. CI is green, and `scripts/ci-state.sh verdicts` passes with
   `verdict_moves` as it was; a move that differs gets a new review.
5. A ledger row, `rebase`.

## Merge

Merge your own pull request, without asking, when AGENTS.md's list holds:

| Item | Is |
|---|---|
| reviewed whole | the head is the one reviewed, or only pushes followed that need no review (`review-loop`, "Stop") |
| nothing open | `PR_CHECK_NUMBER=<n> make pr-check` passes on the pull request as sent; exit 3: [commands.md](commands.md) |
| CI green | `scripts/ci-state.sh wait`: the head's `ci.yml` run has finished and passed, and the newest run of each check of the head is `success`; the fuzz job may still run |
| no conflict | GitHub's `mergeable` is `true`; the latest main is not needed |
| main not red | `scripts/ci-state.sh main`: the newest finished `Rust verification` run of a push to main that was not cancelled is `success`; a pull request that repairs main is free of this |
| no release under way | read after the waits: no open pull request of another names the release task of the open milestone, and `git ls-remote --tags origin` has the tag of the newest milestone whose release task is done; free of this are the release task, a repair of main, and what the release waits for: a required task, a fuzz run to handle, a milestone's lines, the fix of what the release checklist found; held: tell the session that started yours, or the owner, and go on once the tag is there |
| merged with main | `scripts/merge-check.sh`, after the waits: the repository checks pass on the head merged with current main |
| task done | each `done_when` item is shown, nothing is open, and a figure's judgement passed ([measured figures](../../../docs/testing.md#measured-figures)) |
| verdict moves | `scripts/ci-state.sh verdicts <n>`: `verdict_moves` names each move CI's "Verdict report" job lists for the head, and no other |

1. Squash, with the head you checked pinned, the title as subject and the
   commit's body as body.
2. Read main's checks of the merge commit, or of the newer one `wait` names
   (exit 2: replaced). One this change turned red is repaired first, in a pull
   request of a new task.
3. Tell the owner: the merge commit, what was decided without asking, the
   follow-ups, `not_checked`, each `shown: after merge` once it is shown, and the review's report (`review-loop`, "Report").
